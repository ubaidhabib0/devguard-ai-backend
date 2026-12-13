from datetime import datetime, timezone
from typing import Literal

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession
from starlette.concurrency import run_in_threadpool

from .assessments import bounded_body
from .auth import resolve_user
from .config import PUBLIC_ORIGIN, STRIPE_PRICES, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, WEB_RISK_API_KEY
from .db import Session, User, effective_tier, session_dependency

router = APIRouter(prefix="/billing", tags=["Billing"])
stripe.api_key = STRIPE_SECRET_KEY
stripe.default_http_client = stripe.RequestsClient(timeout=8)
PLANS = {"monthly": (599, "month"), "yearly": (1390, "year")}
EVENTS = {"checkout.session.completed", "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted", "invoice.paid", "invoice.payment_failed"}


def billing_enabled():
    return bool(STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET and all(STRIPE_PRICES.values()))


def require_billing():
    if not billing_enabled():
        raise HTTPException(503, "Stripe billing is not configured.")


@router.get("/configuration")
def configuration(_: User = Depends(resolve_user)):
    return {"billing_enabled": billing_enabled(), "reputation_enabled": bool(WEB_RISK_API_KEY)}


@router.post("/checkout")
def checkout(term: Literal["monthly", "yearly"], user: User = Depends(resolve_user), db: OrmSession = Depends(session_dependency)):
    require_billing()
    user = db.scalar(select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True))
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
                if session.metadata and session.metadata.to_dict().get("devguard_term") == term:
                    return {"url": session.url}
                stripe.checkout.Session.expire(session.id)
        session = stripe.checkout.Session.create(
            customer=user.stripe_customer, mode="subscription", line_items=[{"price": STRIPE_PRICES[term], "quantity": 1}],
            metadata={"devguard_term": term}, success_url=f"{PUBLIC_ORIGIN}/?billing=success",
            cancel_url=f"{PUBLIC_ORIGIN}/?billing=cancelled",
        )
        return {"url": session.url}
    except stripe.StripeError as exc:
        raise HTTPException(502, "Stripe checkout is temporarily unavailable.") from exc


@router.post("/portal")
def portal(user: User = Depends(resolve_user)):
    require_billing()
    if not user.stripe_customer:
        raise HTTPException(409, "This account does not have a billing customer yet.")
    try:
        session = stripe.billing_portal.Session.create(customer=user.stripe_customer, return_url=PUBLIC_ORIGIN)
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
        current = stripe.Subscription.list(customer=customer_id, status="all", limit=30)
        for subscription in current.auto_paging_iter():
            data = subscription.to_dict()
            if data["status"] not in {"active", "trialing"}:
                continue
            for item in data.get("items", {}).get("data", []):
                end = item.get("current_period_end") or data.get("current_period_end")
                if item.get("price", {}).get("id") in STRIPE_PRICES.values() and isinstance(end, int):
                    end_dates.append(end)
        user.pro_until = datetime.fromtimestamp(max(end_dates), timezone.utc) if end_dates else None
        user.subscription_tier = "pro" if end_dates else "free"


@router.post("/webhook")
async def webhook(request: Request):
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
