"""Hosted Safepay subscriptions; only signed v2 events can grant access.

Provider contracts and their remaining sandbox checks are documented in
docs/BILLING_SETUP.md. No payment credentials or raw webhook bodies are stored.
"""
import hashlib
import hmac
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from threading import Lock
from urllib.parse import urlencode
from uuid import UUID

import httpx
from fastapi import HTTPException
from sqlalchemy import case, select
from sqlalchemy.exc import IntegrityError

from .auth import profile
from .config import (BILLING_PROVIDER, PUBLIC_ORIGIN, SAFEPAY_ENV, SAFEPAY_LIVE_ENABLED,
                     SAFEPAY_PLANS, SAFEPAY_SECRET_KEY, SAFEPAY_WEBHOOK_SECRET)
from .db import BillingEvent, BillingSubscription, Session, User, effective_tier, utc, utc_now
from .packages import fetch_json

PLANS = {"monthly": (599, "MONTH"), "yearly": (1390, "YEAR")}
HOSTS = {
    "sandbox": ("https://sandbox.api.getsafepay.com", "https://sandbox.api.getsafepay.com"),
    "production": ("https://api.getsafepay.com", "https://getsafepay.com"),
}
EVENT_STATES = {
    "subscription.created": "pending",
    "subscription.payment.succeeded": "active",
    "subscription.payment.failed": "payment_failed",
    "subscription.canceled": "cancelled",
    "subscription.paused": "paused",
    "subscription.resumed": "active",
    "subscription.unpaid": "unpaid",
    "subscription.ended": "ended",
    "subscription.updated": None,
}
PROVIDER_STATES = {"INCOMPLETE": "pending", "ACTIVE": "active", "PAST_DUE": "payment_failed",
                   "UNPAID": "unpaid", "CANCELED": "cancelled", "PAUSED": "paused", "ENDED": "ended"}
TERMINAL = {"cancelled", "ended"}
STATE_ORDER = {"pending": 0, "active": 1, "payment_failed": 2, "unpaid": 3, "paused": 4, "ended": 5, "cancelled": 6}
_plan_cache = {}
_plan_cache_lock = Lock()
logger = logging.getLogger(__name__)
_MISSING = object()


def diagnostic_type(value):
    if value is _MISSING:
        return "missing"
    return {dict: "object", list: "array", str: "string", bool: "boolean", int: "integer",
            float: "number", type(None): "null"}.get(type(value), "other")


def plan_mismatches(actual, expected, prefix=""):
    # Log only fixed field names/types and expected public plan values, never provider values or IDs.
    return [{"field": prefix + field, "actual_type": diagnostic_type(actual.get(field, _MISSING)),
             "expected_type": diagnostic_type(value),
             "expected": "configured_plan_id" if field == "token" else value}
            for field, value in expected.items()
            if type(actual.get(field, _MISSING)) is not type(value) or actual.get(field) != value]


def configured():
    return bool(BILLING_PROVIDER == "safepay" and SAFEPAY_ENV in HOSTS
                and SAFEPAY_SECRET_KEY and SAFEPAY_WEBHOOK_SECRET)


def checkout_ready():
    return configured() and (SAFEPAY_ENV == "sandbox" or SAFEPAY_LIVE_ENABLED)


def require_configured(*, checkout=False):
    if not (checkout_ready() if checkout else configured()):
        raise HTTPException(503, "Payments are not available yet. Please try again later.")


def provider_id(value, prefix):
    if not isinstance(value, str) or len(value) > 128 or not re.fullmatch(rf"{prefix}_[A-Za-z0-9-]+", value):
        raise HTTPException(400, "Invalid payment identifier.")
    return value


def api_request(method, path):
    require_configured()
    operation = ("plan_lookup" if method == "GET" and path.startswith("/client/plans/v1/") else
                 "subscription_lookup" if method == "GET" and path.startswith("/client/subscriptions/v1/") else
                 "checkout_token" if path == "/client/passport/v1/token" else
                 "subscription_cancel" if path.startswith("/client/subscriptions/v1/") and path.endswith("/cancel") else
                 "provider_request")
    try:
        response = fetch_json(method, HOSTS[SAFEPAY_ENV][0] + path, timeout=6, max_bytes=128 * 1024,
                              headers={"X-SFPY-MERCHANT-SECRET": SAFEPAY_SECRET_KEY},
                              **({"json": {}} if method == "POST" else {}))
    except (httpx.HTTPError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        reason = "transport_error" if isinstance(exc, httpx.HTTPError) else "response_processing_error"
        http_status = None
        if isinstance(exc, httpx.HTTPStatusError):
            reason, http_status = "http_status", exc.response.status_code
        elif isinstance(exc, json.JSONDecodeError):
            reason = "invalid_json"
        elif isinstance(exc, ValueError):
            # These are fixed messages owned by fetch_json; all other text stays private.
            reason = {"Compressed provider responses are unsupported.": "unsupported_content_encoding",
                      "Provider response exceeds the size limit.": "response_too_large",
                      "Provider response exceeded the scan limits.": "response_budget_exceeded"}.get(str(exc), "invalid_response")
        logger.warning("safepay_diagnostic operation=%s reason=%s http_status=%s exception=%s",
                       operation, reason, http_status, type(exc).__name__)
        # No exception text/traceback, URL, headers, or provider response bodies enter these logs.
        raise HTTPException(502, "The payment service is temporarily unavailable.") from exc
    reason = ("response_not_object" if not isinstance(response, dict) else
              "response_data_missing" if "data" not in response else
              "response_status_not_object" if not isinstance(response.get("status") or {}, dict) else
              "provider_errors" if (response.get("status") or {}).get("errors") else None)
    if reason:
        logger.warning("safepay_diagnostic operation=%s reason=%s", operation, reason)
        raise HTTPException(502, "The payment service is temporarily unavailable.")
    return response["data"]


def validate_plan(term):
    plan_id = SAFEPAY_PLANS.get(term, "")
    if not plan_id:
        raise HTTPException(503, "This payment plan is not available yet.")
    provider_id(plan_id, "plan")
    data = api_request("GET", f"/client/plans/v1/{plan_id}/")
    plan = data.get("plan") if isinstance(data, dict) else None
    amount, interval = PLANS[term]
    if not isinstance(plan, dict):
        logger.warning("safepay_diagnostic operation=plan_lookup reason=plan_shape field=%s actual_type=%s expected_type=object",
                       "data.plan" if isinstance(data, dict) else "data",
                       diagnostic_type(data.get("plan", _MISSING) if isinstance(data, dict) else data))
        raise HTTPException(503, "This payment plan is not available yet.")
    mismatches = plan_mismatches(plan, {"token": plan_id, "active": True, "archived": False,
                                      "amount": str(amount), "currency": "USD", "interval": interval,
                                      "interval_count": 1, "type": "RECURRING", "trial_period_days": 0,
                                      "number_of_billing_cycles": 0})
    if mismatches:
        logger.warning("safepay_diagnostic operation=plan_lookup reason=plan_field_mismatch fields=%s", json.dumps(mismatches, sort_keys=True))
        raise HTTPException(503, "This payment plan is not available yet.")
    money = plan.get("price_money")
    if money is not None:
        if not isinstance(money, dict):
            logger.warning("safepay_diagnostic operation=plan_lookup reason=plan_shape field=price_money actual_type=%s expected_type=object", diagnostic_type(money))
            raise HTTPException(503, "This payment plan is not available yet.")
        mismatches = plan_mismatches(money, {"amount": str(amount), "currency": "USD"}, "price_money.")
        if mismatches:
            logger.warning("safepay_diagnostic operation=plan_lookup reason=plan_field_mismatch fields=%s", json.dumps(mismatches, sort_keys=True))
            raise HTTPException(503, "This payment plan is not available yet.")
    return plan


def plan_enabled(term):
    if not checkout_ready() or not SAFEPAY_PLANS.get(term):
        return False
    key = (SAFEPAY_ENV, term, SAFEPAY_PLANS[term])
    with _plan_cache_lock:
        cached = _plan_cache.get(key)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        try:
            validate_plan(term)
            enabled = True
        except HTTPException:
            enabled = False
        _plan_cache[key] = (time.monotonic() + (30 if enabled else 5), enabled)
        return enabled


def subscription_priority():
    # A delayed event for an older checkout may arrive after a newer attempt.
    # Always manage a bound nonterminal subscription before any pending URL.
    bound = BillingSubscription.provider_subscription_id.is_not(None)
    return case((bound & BillingSubscription.status.not_in(TERMINAL), 0), else_=1)


def owned_subscription(db, user_id, reference=None, *, lock=False):
    query = select(BillingSubscription).where(BillingSubscription.user_id == user_id,
                                              BillingSubscription.provider == "safepay",
                                              BillingSubscription.environment == SAFEPAY_ENV)
    query = query.where(BillingSubscription.id == reference) if reference else query.order_by(
        subscription_priority(), BillingSubscription.created_at.desc()).limit(1)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    record = db.scalar(query)
    if reference and not record:
        raise HTTPException(404, "The subscription was not found.")
    return record


def can_cancel(record):
    return bool(configured() and record and record.provider_subscription_id
                and record.status not in TERMINAL and not record.cancel_requested_at)


def status(user, record):
    paid = bool(record and record.paid_until)
    return {
        "user": profile(user), "reference": record.id if record else None,
        "verified": bool(record and record.last_event_id),
        "subscription_status": record.status if record else "none",
        "current_period_end": record.paid_until if record else None,
        "cancel_at_period_end": False,
        "can_cancel": can_cancel(record),
        "cancellation_pending": bool(record and record.cancel_requested_at and record.status not in TERMINAL),
        "checkout_status": "complete" if paid else ("open" if record else None),
        "payment_status": "paid" if paid else ("unpaid" if record else None),
    }


def checkout(term, user, db):
    require_configured(checkout=True)
    # Do not rely on the short-lived configuration cache when money will be charged.
    validate_plan(term)
    token = api_request("POST", "/client/passport/v1/token")
    if not isinstance(token, str) or not 16 <= len(token) <= 4096:
        raise HTTPException(502, "The payment service returned an invalid checkout token.")
    user = db.scalar(select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True))
    if user is None:
        raise HTTPException(401, "Sign in to continue.")
    if effective_tier(user) == "pro":
        raise HTTPException(409, "Your account already has Pro access. Manage the existing subscription first.")
    existing = db.scalar(select(BillingSubscription).where(
        BillingSubscription.user_id == user.id, BillingSubscription.provider == "safepay",
        BillingSubscription.environment == SAFEPAY_ENV, BillingSubscription.status.not_in(TERMINAL)
    ).order_by(subscription_priority(), BillingSubscription.created_at.desc()).limit(1))
    if existing and (existing.provider_subscription_id or existing.cancel_requested_at):
        raise HTTPException(409, "Manage your existing subscription before starting another checkout.")
    if existing and utc(existing.created_at) > utc_now() - timedelta(minutes=65):
        if existing.term != term or existing.plan_id != SAFEPAY_PLANS[term]:
            raise HTTPException(409, "Another plan checkout is pending. Return to that plan or try again later.")
        record = existing
    else:
        record = BillingSubscription(user_id=user.id, provider="safepay", environment=SAFEPAY_ENV,
                                     plan_id=SAFEPAY_PLANS[term], term=term, unit_amount=PLANS[term][0], currency="USD")
        db.add(record)
    db.commit()
    params = {"plan_id": record.plan_id, "reference": record.id, "auth_token": token, "env": SAFEPAY_ENV,
              "redirect_url": f"{PUBLIC_ORIGIN}/?billing=success&reference={record.id}#plans",
              "cancel_url": f"{PUBLIC_ORIGIN}/?billing=cancelled&reference={record.id}#plans"}
    return {"url": HOSTS[SAFEPAY_ENV][1] + "/checkout/auth/login?" + urlencode(params)}


def cancel(reference, user, db):
    require_configured()
    db.scalar(select(User).where(User.id == user.id).with_for_update())
    record = owned_subscription(db, user.id, reference, lock=True)
    if record.status in TERMINAL or record.cancel_requested_at:
        return status(user, record)
    if not record.provider_subscription_id:
        raise HTTPException(409, "No confirmed subscription is available to cancel yet.")
    api_request("POST", f"/client/subscriptions/v1/{provider_id(record.provider_subscription_id, 'sub')}/cancel")
    record.cancel_requested_at = utc_now()
    db.commit()
    return status(user, record)


def timestamp_ns(value):
    if not isinstance(value, dict):
        raise HTTPException(400, "Invalid event timestamp.")
    seconds, nanos = value.get("seconds"), value.get("nanos", 0)
    if type(seconds) is not int or type(nanos) is not int or not 0 <= seconds <= 9_223_372_035 or not 0 <= nanos < 1_000_000_000:
        raise HTTPException(400, "Invalid event timestamp.")
    return seconds * 1_000_000_000 + nanos


def timestamp(value):
    nanos = timestamp_ns(value)
    return datetime.fromtimestamp(nanos // 1_000_000_000, timezone.utc).replace(microsecond=(nanos % 1_000_000_000) // 1000)


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def verify_event(raw, signature):
    require_configured()
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", signature):
        raise HTTPException(401, "Invalid payment event signature.")
    expected = hmac.digest(SAFEPAY_WEBHOOK_SECRET.encode(), raw, "sha512")
    if not hmac.compare_digest(expected, bytes.fromhex(signature)):
        raise HTTPException(401, "Invalid payment event signature.")
    try:
        event = json.loads(raw, object_pairs_hook=unique_json, parse_constant=lambda _: None)
        if not isinstance(event, dict) or not isinstance(event.get("type"), str):
            raise ValueError("Invalid event")
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HTTPException(400, "Invalid payment event.") from exc
    return event


def checkout_reference(value):
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise HTTPException(400, "Invalid checkout reference.") from exc


def resolve_reference(data, subscription_id):
    """Resolve ownership only for an already authenticated v2 event."""
    if "reference" in data:
        return checkout_reference(data["reference"])

    # Replays and renewals use the immutable local binding even during an outage.
    # Close the read transaction before contacting the merchant API.
    with Session() as db:
        bound = db.scalar(select(BillingSubscription.id).where(
            BillingSubscription.provider == "safepay",
            BillingSubscription.environment == SAFEPAY_ENV,
            BillingSubscription.provider_subscription_id == subscription_id))
    if bound:
        return bound

    # Some v2 payloads omit the merchant reference on first delivery. A provider
    # read can supply that reference, never the payment state or paid period.
    result = api_request("GET", f"/client/subscriptions/v1/{subscription_id}")
    sub = result.get("subscription") if isinstance(result, dict) else None
    amount, currency = data.get("amount"), data.get("currency")
    if (not isinstance(sub, dict) or sub.get("token") != subscription_id
            or sub.get("plan_id") != data.get("plan_id")
            or type(amount) is not int or sub.get("price_amount") != str(amount)
            or sub.get("price_currency") != currency or not sub.get("reference")):
        raise HTTPException(409, "The event has no verified checkout reference.")
    money = sub.get("price_money")
    if money is not None and (not isinstance(money, dict) or money.get("amount") != str(amount)
                              or money.get("currency") != currency):
        raise HTTPException(409, "The subscription price is inconsistent.")
    return checkout_reference(sub["reference"])


def process_event(raw, signature):
    event = verify_event(raw, signature)
    kind = event["type"]
    if kind not in EVENT_STATES:
        # Generic payment.succeeded has no subscription correlation and never grants Pro.
        return {"received": True}
    event_id = provider_id(event.get("token"), "evt")
    if event.get("version") != "2.0.0" or not isinstance(event.get("data"), dict):
        raise HTTPException(400, "Unsupported payment event format.")
    data = event["data"]
    subscription_ids = [provider_id(data[key], "sub") for key in ("id", "subscription_id", "sub_id") if key in data]
    if not subscription_ids or len(set(subscription_ids)) != 1:
        raise HTTPException(400, "Inconsistent subscription identifiers.")
    subscription_id = subscription_ids[0]
    event_ns = timestamp_ns(event.get("created_at"))
    if event_ns > int((utc_now() + timedelta(minutes=5)).timestamp()) * 1_000_000_000:
        raise HTTPException(400, "Invalid event timestamp.")
    if not isinstance(data.get("status"), str):
        raise HTTPException(400, "Invalid subscription state.")
    reference = resolve_reference(data, subscription_id)
    # Delivery-attempt metadata can change on a retry; the signed business payload cannot.
    digest = hashlib.sha256(json.dumps({key: event[key] for key in ("token", "type", "version", "created_at", "data")},
                                     sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    try:
        with Session.begin() as db:
            record = db.scalar(select(BillingSubscription).where(
                BillingSubscription.provider == "safepay", BillingSubscription.environment == SAFEPAY_ENV,
                BillingSubscription.id == reference))
            if not record:
                raise HTTPException(409, "The event has no verified checkout reference.")
            # Use the same lock order as checkout/cancellation. A subscription ID is bound once.
            user = db.scalar(select(User).where(User.id == record.user_id).with_for_update())
            record = db.scalar(select(BillingSubscription).where(BillingSubscription.id == record.id).with_for_update().execution_options(populate_existing=True))
            if record.provider_subscription_id not in {None, subscription_id}:
                raise HTTPException(409, "The subscription does not match its checkout reference.")
            if data.get("plan_id") != record.plan_id or type(data.get("amount")) is not int or data["amount"] != record.unit_amount or data.get("currency") != record.currency:
                raise HTTPException(409, "The payment does not match the selected plan.")
            duplicate = db.scalar(select(BillingEvent).where(BillingEvent.provider == "safepay", BillingEvent.environment == SAFEPAY_ENV, BillingEvent.event_id == event_id))
            if duplicate:
                if duplicate.subscription_id != record.id or duplicate.payload_sha256 != digest:
                    raise HTTPException(409, "The payment event conflicts with a previously verified event.")
                return {"received": True}
            new_state = EVENT_STATES[kind]
            provider_state = PROVIDER_STATES.get(data.get("status"))
            if kind == "subscription.updated":
                new_state = provider_state
            if not new_state or not provider_state or (kind == "subscription.payment.succeeded" and provider_state != "active"):
                raise HTTPException(400, "Unsupported subscription state.")
            allowed_states = {"subscription.created": {"pending", "active"},
                              "subscription.payment.failed": {"payment_failed", "unpaid"}}
            if kind != "subscription.updated" and provider_state not in allowed_states.get(kind, {new_state}):
                raise HTTPException(400, "The event type does not match its subscription state.")
            transaction_id, start, end = None, None, None
            if kind == "subscription.payment.succeeded":
                transaction_id = provider_id(data.get("transaction_id"), "txn")
                start, end = timestamp(data.get("current_period_start_date")), timestamp(data.get("current_period_end_date"))
                event_time = timestamp(event["created_at"])
                term_limit = timedelta(days=32 if record.term == "monthly" else 367)
                # The provider's sample allows a small cycle-clock difference. Never grant
                # future coverage early or turn a short distant-future period into years of Pro.
                if (data.get("transaction_status") != "COMPLETE" or not start < end or end - start > term_limit
                        or start > event_time + timedelta(minutes=5) or start > utc_now()
                        or end > event_time + term_limit + timedelta(minutes=5)):
                    raise HTTPException(409, "The payment period could not be verified.")
                previous = db.scalar(select(BillingEvent).where(BillingEvent.provider == "safepay", BillingEvent.environment == SAFEPAY_ENV, BillingEvent.transaction_id == transaction_id))
                if previous:
                    if previous.subscription_id != record.id or utc(previous.period_start) != start or utc(previous.period_end) != end:
                        raise HTTPException(409, "The transaction conflicts with an existing payment.")
                    return {"received": True}
            record.provider_subscription_id = subscription_id
            db.add(BillingEvent(provider="safepay", environment=SAFEPAY_ENV, event_id=event_id,
                                event_type=kind, subscription_id=record.id, transaction_id=transaction_id,
                                event_created_ns=event_ns, payload_sha256=digest, period_start=start, period_end=end))
            if end and (not record.paid_until or end > utc(record.paid_until)):
                record.paid_until = end
            newer = event_ns > record.last_event_created_ns or (
                event_ns == record.last_event_created_ns and STATE_ORDER[new_state] > STATE_ORDER[record.status])
            if newer:
                # Cancellation/end is terminal for this provider subscription, even if an older
                # charge notification is delivered later or recreated with a new event ID.
                if record.status not in TERMINAL:
                    record.status = new_state
                record.last_event_created_ns, record.last_event_id = event_ns, event_id
            db.flush()
            paid = db.scalars(select(BillingSubscription).where(BillingSubscription.user_id == user.id,
                                BillingSubscription.provider == "safepay", BillingSubscription.environment == SAFEPAY_ENV,
                                BillingSubscription.paid_until > utc_now())).all()
            paid_dates = [utc(item.paid_until) for item in paid]
            # Renewal status cannot erase time already purchased, including a legacy paid
            # entitlement. Only a verified successful payment can introduce a later end date.
            if user.subscription_tier == "pro" and user.pro_until and utc(user.pro_until) > utc_now():
                paid_dates.append(utc(user.pro_until))
            user.pro_until = max(paid_dates, default=None)
            user.subscription_tier = "pro" if user.pro_until else "free"
    except IntegrityError as exc:
        # Database uniqueness is the final race/replay barrier. The provider may safely retry.
        raise HTTPException(409, "The payment event conflicts with an existing subscription.") from exc
    return {"received": True}
