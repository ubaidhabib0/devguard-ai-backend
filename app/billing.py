from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession
from starlette.concurrency import run_in_threadpool

from .assessments import bounded_body
from . import safepay
from .auth import profile, resolve_user
from .config import BILLING_PROVIDER, PUBLIC_ORIGIN, SAFEPAY_ENV, STRIPE_PRICES, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, WEB_RISK_API_KEY
from .db import BillingEvent, BillingSubscription, Session, User, effective_tier, session_dependency, utc

router = APIRouter(prefix="/billing", tags=["Billing"])
stripe.api_key = STRIPE_SECRET_KEY
stripe.default_http_client = stripe.RequestsClient(timeout=8)
PLANS = {"monthly": (599, "month"), "yearly": (1390, "year")}
EVENTS = {"checkout.session.completed", "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted", "invoice.paid", "invoice.payment_failed"}


def billing_enabled():
    return bool(STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET and any(STRIPE_PRICES.values()))


def checkout_configured():
    if BILLING_PROVIDER == "safepay":
        return safepay.checkout_ready() and any(safepay.SAFEPAY_PLANS.values())
    return BILLING_PROVIDER == "stripe" and billing_enabled()


def require_billing():
    if not billing_enabled():
        raise HTTPException(503, "Stripe billing is not configured.")


def plan_catalog():
    provider = BILLING_PROVIDER
    mode = "unconfigured"
    if provider == "safepay" and SAFEPAY_ENV in safepay.HOSTS:
        mode = "test" if SAFEPAY_ENV == "sandbox" else "live"
    elif provider == "stripe" and STRIPE_SECRET_KEY.startswith(("sk_test_", "rk_test_", "sk_live_", "rk_live_")):
        mode = "test" if "_test_" in STRIPE_SECRET_KEY else "live"
    return {"provider": provider, "provider_name": {"stripe": "Stripe", "safepay": "Safepay"}.get(provider, "Payments"),
            "mode": mode, "plans": {term: {"unit_amount": amount, "currency": "usd", "interval": interval,
                "enabled": safepay.plan_enabled(term) if provider == "safepay" else bool(provider == "stripe" and billing_enabled() and STRIPE_PRICES[term])}
                for term, (amount, interval) in PLANS.items()}}


@router.get("/plans")
def public_plans():
    return plan_catalog()


@router.get("/configuration")
def configuration(user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    catalog = plan_catalog()
    enabled = any(plan["enabled"] for plan in catalog["plans"].values())
    return {**catalog, "billing_enabled": enabled, "checkout_enabled": enabled,
            "portal_enabled": bool(BILLING_PROVIDER == "stripe" and STRIPE_SECRET_KEY and user.stripe_customer),
            "cancel_enabled": safepay.configured(), "reputation_enabled": bool(WEB_RISK_API_KEY)}


@router.post("/checkout")
def checkout(term: Literal["monthly", "yearly"], user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    if BILLING_PROVIDER == "safepay":
        return safepay.checkout(term, user, db)
    if BILLING_PROVIDER != "stripe":
        raise HTTPException(503, "Payments are not available yet. Please try again later.")
    require_billing()
    if not STRIPE_PRICES[term]:
        raise HTTPException(503, "This payment plan is not available yet.")
    user = db.scalar(select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True))
    if user is None:
        raise HTTPException(401, "Sign in to continue.")
    if effective_tier(user) == "pro":
        raise HTTPException(409, "Use Manage billing to change your subscription.")
    try:
        price = stripe.Price.retrieve(STRIPE_PRICES[term]).to_dict()
        amount, interval = PLANS[term]
        recurring = price.get("recurring") or {}
        if not price.get("active") or price.get("unit_amount") != amount or price.get("currency") != "usd" or recurring.get("interval") != interval or recurring.get("interval_count") != 1:
            raise HTTPException(503, "The configured Stripe price does not match the selected plan.")
        if not user.stripe_customer:
            customer = stripe.Customer.create(email=user.email, metadata={"devguard_user": user.id}, idempotency_key=f"devguard-customer-{user.id}")
            user.stripe_customer = customer.id
            db.commit()
            user = db.scalar(select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True))
        current = stripe.Subscription.list(customer=user.stripe_customer, status="all", limit=30)
        if any(item.status in {"active", "trialing", "past_due", "unpaid", "incomplete", "paused"} for item in current.auto_paging_iter()):
            raise HTTPException(409, "Use Manage billing to review your existing subscription.")
        existing = stripe.checkout.Session.list(customer=user.stripe_customer, status="open", limit=20)
        for session in existing.auto_paging_iter():
            if session.mode == "subscription" and session.url:
                metadata = session.metadata.to_dict() if session.metadata else {}
                if metadata.get("devguard_term") not in PLANS or metadata.get("devguard_user", user.id) != user.id:
                    continue
                if metadata["devguard_term"] == term:
                    return {"url": session.url}
                stripe.checkout.Session.expire(session.id)
        session = stripe.checkout.Session.create(
            customer=user.stripe_customer, mode="subscription", line_items=[{"price": STRIPE_PRICES[term], "quantity": 1}],
            metadata={"devguard_term": term, "devguard_user": user.id}, client_reference_id=user.id,
            success_url=f"{PUBLIC_ORIGIN}/?billing=success&session_id={{CHECKOUT_SESSION_ID}}#plans",
            cancel_url=f"{PUBLIC_ORIGIN}/?billing=cancelled#plans",
        )
        return {"url": session.url}
    except stripe.StripeError as exc:
        raise HTTPException(502, "Stripe checkout is temporarily unavailable.") from exc


@router.post("/portal")
def portal(user: User = Depends(resolve_user)):
    if BILLING_PROVIDER != "stripe" or not STRIPE_SECRET_KEY:
        raise HTTPException(503, "Billing management is not available yet.")
    if not user.stripe_customer:
        raise HTTPException(409, "This account does not have a billing customer yet.")
    try:
        session = stripe.billing_portal.Session.create(customer=user.stripe_customer, return_url=f"{PUBLIC_ORIGIN}/?billing=portal#plans")
        return {"url": session.url}
    except stripe.StripeError as exc:
        raise HTTPException(502, "Stripe billing management is temporarily unavailable.") from exc


def reconcile(customer_id):
    with Session.begin() as db:
        user = db.scalar(select(User).where(User.stripe_customer == customer_id).with_for_update())
        if not user:
            return
        # Read Stripe's current state so repeated or out-of-order events produce the same entitlement.
        end_dates = []
        if effective_tier(user) == "pro":
            end_dates.append(int(utc(user.pro_until).timestamp()))
        current = stripe.Subscription.list(customer=customer_id, status="all", limit=30, expand=["data.latest_invoice"])
        latest = None
        for subscription in current.auto_paging_iter():
            data = subscription.to_dict()
            if not latest or data.get("created", 0) > latest.get("created", 0):
                latest = data
            if data["status"] not in {"active", "trialing"}:
                continue
            # Delayed payments and send_invoice can be active before the invoice is paid.
            invoice = data.get("latest_invoice")
            if data["status"] == "active" and (not isinstance(invoice, dict) or invoice.get("status") != "paid"):
                continue
            for item in data.get("items", {}).get("data", []):
                end = item.get("current_period_end") or data.get("current_period_end")
                if item.get("price", {}).get("id") in STRIPE_PRICES.values() and isinstance(end, int):
                    end_dates.append(end)
        user.pro_until = datetime.fromtimestamp(max(end_dates), timezone.utc) if end_dates else None
        user.subscription_tier = "pro" if end_dates else "free"
        return {"user": profile(user), "verified": True, "reference": None, "cancellation_pending": False,
                "can_cancel": False, "subscription_status": latest.get("status", "none") if latest else "none",
                "cancel_at_period_end": bool(latest and latest.get("cancel_at_period_end")),
                "current_period_end": user.pro_until, "checkout_status": None, "payment_status": None}


class BillingSync(BaseModel):
    reference: UUID | None = None
    session_id: str | None = Field(default=None, max_length=255, pattern=r"^cs_[A-Za-z0-9_]+$")

    @model_validator(mode="after")
    def one_reference(self):
        if self.reference and self.session_id:
            raise ValueError("Provide one checkout identifier.")
        return self


class BillingCancel(BaseModel):
    reference: UUID


@router.post("/sync")
def sync(payload: BillingSync, user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    if BILLING_PROVIDER == "safepay":
        if payload.session_id:
            raise HTTPException(400, "This checkout belongs to a different payment provider.")
        record = safepay.owned_subscription(db, user.id, str(payload.reference) if payload.reference else None)
        return safepay.status(user, record)
    if BILLING_PROVIDER != "stripe" or not STRIPE_SECRET_KEY:
        raise HTTPException(503, "Payments are not available yet. Please try again later.")
    if not user.stripe_customer and not payload.reference and not payload.session_id:
        return {**safepay.status(user, None), "verified": False}
    if payload.reference or not user.stripe_customer:
        raise HTTPException(404, "The subscription was not found.")
    try:
        checkout_data = None
        if payload.session_id:
            checkout_data = stripe.checkout.Session.retrieve(payload.session_id, expand=["line_items"]).to_dict()
            if checkout_data.get("customer") != user.stripe_customer:
                raise HTTPException(404, "The checkout was not found.")
            items = (checkout_data.get("line_items") or {}).get("data", [])
            if checkout_data.get("mode") != "subscription" or checkout_data.get("livemode") is not ("_live_" in STRIPE_SECRET_KEY) or len(items) != 1 or items[0].get("price", {}).get("id") not in STRIPE_PRICES.values():
                raise HTTPException(409, "The checkout does not match this account's subscription plan.")
            if (checkout_data.get("metadata") or {}).get("devguard_user", user.id) != user.id:
                raise HTTPException(404, "The checkout was not found.")
        result = reconcile(user.stripe_customer)
        if checkout_data:
            result.update(checkout_status=checkout_data.get("status"), payment_status=checkout_data.get("payment_status"))
        return result
    except stripe.InvalidRequestError as exc:
        if getattr(exc, "code", None) == "resource_missing":
            raise HTTPException(409, "This billing profile is unavailable. Contact support before starting another checkout.") from exc
        raise HTTPException(502, "Billing status could not be verified. Please try again.") from exc
    except stripe.StripeError as exc:
        raise HTTPException(502, "Billing status could not be verified. Please try again.") from exc


@router.post("/cancel")
def cancel_subscription(payload: BillingCancel, user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    return safepay.cancel(str(payload.reference), user, db)


@router.get("/history")
def payment_history(user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    payments = db.execute(select(BillingEvent, BillingSubscription).join(BillingSubscription).where(
        BillingSubscription.user_id == user.id, BillingSubscription.provider == "safepay",
        BillingSubscription.environment == SAFEPAY_ENV, BillingEvent.transaction_id.is_not(None)
    ).order_by(BillingEvent.event_created_ns.desc()).limit(20)).all()
    return {"payments": [{"reference": record.id, "provider": record.provider, "unit_amount": record.unit_amount,
                           "currency": record.currency.lower(), "paid_at": datetime.fromtimestamp(event.event_created_ns / 1_000_000_000, timezone.utc),
                           "period_start": event.period_start, "period_end": event.period_end} for event, record in payments]}


@router.post("/webhook/safepay")
async def safepay_webhook(request: Request):
    raw = await bounded_body(request, 256 * 1024)
    return await run_in_threadpool(safepay.process_event, raw, request.headers.get("x-sfpy-signature", ""))


@router.post("/webhook")
async def webhook(request: Request):
    if BILLING_PROVIDER != "stripe":
        raise HTTPException(503, "This payment provider is not active.")
    require_billing()
    raw = await bounded_body(request, 256 * 1024)
    try:
        event = stripe.Webhook.construct_event(raw, request.headers.get("stripe-signature", ""), STRIPE_WEBHOOK_SECRET)
    except (ValueError, stripe.SignatureVerificationError) as exc:
        raise HTTPException(400, "Invalid Stripe signature or event.") from exc
    if event.type in EVENTS:
        customer_id = event.data.object.to_dict().get("customer")
        if isinstance(customer_id, str) and customer_id.startswith("cus_"):
            try:
                await run_in_threadpool(reconcile, customer_id)
            except stripe.StripeError as exc:
                raise HTTPException(502, "Stripe entitlement could not be verified.") from exc
    return {"received": True}
