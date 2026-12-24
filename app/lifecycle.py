"""Account recovery and durable closure requests; never perform live billing actions."""
from datetime import timedelta
from email.message import EmailMessage
from hashlib import sha256
import hmac
import logging
import json
import secrets
import smtplib
import ssl
import time
from typing import Literal
from uuid import UUID

import bcrypt
import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .auth import COOKIE, password_input, require_origin, resolve_user
from .config import (CLOSURE_REQUESTS_ENABLED, RECOVERY_ENABLED, RECOVERY_MAIL_FROM,
                     IDENTITY_MAIL_PROVIDER, IDENTITY_RESEND_API_KEY, IDENTITY_STAGING_RECIPIENT, STAGING, plain_mailbox,
                     RECOVERY_SMTP_HOST, RECOVERY_SMTP_PASSWORD, RECOVERY_SMTP_USERNAME,
                     SECURE_TRANSPORT)
from .db import AccountClosureRequest, PasswordRecovery, User, session_dependency, utc, utc_now

router = APIRouter(prefix="/auth", tags=["Account lifecycle"])
log = logging.getLogger(__name__)
RECOVERY_LIFETIME = timedelta(minutes=15)
RECOVERY_COOLDOWN = timedelta(minutes=2)


class RecoveryStart(BaseModel):
    email: EmailStr = Field(max_length=254)


class RecoveryFinish(RecoveryStart):
    code: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    new_password: str = Field(min_length=12, max_length=128)


class ClosureAction(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    confirmation: Literal["REQUEST", "WITHDRAW"]


class ClosureReview(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    action: Literal["review", "resolve"]


def check_origin(request):
    if "origin" in request.headers or COOKIE in request.cookies:
        require_origin(request)


def require_recovery():
    if not RECOVERY_ENABLED:
        raise HTTPException(503, "Password recovery is not enabled. Contact the service operator.")


def require_closure():
    if not CLOSURE_REQUESTS_ENABLED:
        raise HTTPException(503, "Account closure requests are not enabled. Contact the service operator.")


def lock_user(db, user):
    # Conditional guarded write locks the row on PostgreSQL and serializes
    # SQLite transactions. Preserve the auth version unless deliberately reset.
    locked = db.execute(update(User).where(User.id == user.id, User.auth_version == user.auth_version)
                        .values(auth_version=User.auth_version))
    if locked.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Your session changed. Retry with current credentials.")
    db.refresh(user)


def confirm_password(user, password):
    if not bcrypt.checkpw(password_input(password), user.password_hash.encode()):
        raise HTTPException(403, "The current password is incorrect.")


RESEND_EMAIL_ENDPOINT = "https://api.resend.com/emails"


def send_resend_email(recipient, subject, body):
    # Only the fixed official HTTPS send endpoint receives the scoped key and
    # message. Reject redirects and disable ambient proxies. Do not retry
    # ambiguous responses: a successful request may already have sent mail.
    deadline = time.monotonic() + 15
    with httpx.Client(verify=ssl.create_default_context(), trust_env=False,
                      follow_redirects=False, timeout=httpx.Timeout(10.0)) as client:
        with client.stream("POST", RESEND_EMAIL_ENDPOINT,
                           headers={"Authorization": "Bearer " + IDENTITY_RESEND_API_KEY},
                           json={"from": RECOVERY_MAIL_FROM, "to": [recipient],
                                 "subject": subject, "text": body}) as response:
            if response.status_code != 200:
                raise RuntimeError("Email provider did not accept request.")
            # Neither response bodies nor external provider error details are
            # logged. Bound the successful JSON acknowledgement.
            raw = bytearray()
            for chunk in response.iter_bytes(chunk_size=1024):
                if len(raw) + len(chunk) > 8192 or time.monotonic() > deadline:
                    raise RuntimeError("Invalid email provider acknowledgement.")
                raw.extend(chunk)
            acknowledgement = json.loads(raw)
            if not isinstance(acknowledgement, dict) or not isinstance(acknowledgement.get("id"), str):
                raise RuntimeError("Invalid email provider acknowledgement.")
            UUID(acknowledgement["id"])


def send_identity_email(recipient, subject, body):
    """Deliver only via a configured, certificate-verified connection."""
    # Staging can never send to arbitrary public accounts. Generic 202
    # responses remain unchanged; only the approved mailbox receives codes.
    if not plain_mailbox(recipient) or (STAGING and
            recipient.casefold() != IDENTITY_STAGING_RECIPIENT.casefold()):
        return
    try:
        if IDENTITY_MAIL_PROVIDER == "resend":
            send_resend_email(recipient, subject, body)
            return
        message = EmailMessage()
        message["From"] = RECOVERY_MAIL_FROM
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(body)
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(RECOVERY_SMTP_HOST, 465, context=context, timeout=10) as smtp:
            smtp.login(RECOVERY_SMTP_USERNAME, RECOVERY_SMTP_PASSWORD)
            smtp.send_message(message)
    except Exception as error:
        # Never log addresses, codes, message bodies, passwords or provider details.
        log.warning("Identity email delivery failed: %s", type(error).__name__)


def send_recovery_email(recipient, code):
    send_identity_email(recipient, "DevGuard AI password recovery",
        "A DevGuard AI password reset was requested for this address.\n\n"
        f"Enter this one-time code in the app within 15 minutes:\n{code}\n\n"
        "If you did not request this, ignore this email. Do not share the code.")


@router.post("/password/recovery/start", status_code=202)
def start_recovery(payload: RecoveryStart, request: Request, background: BackgroundTasks,
                   db: Session = Depends(session_dependency)):
    check_origin(request)
    require_recovery()
    accepted = {"status": "accepted"}
    user = db.scalar(select(User).where(User.email == str(payload.email).casefold()))
    if user is None or user.role != "user":
        return accepted
    # A concurrent account removal or password change must not reveal the account.
    try:
        lock_user(db, user)
    except HTTPException:
        return accepted
    now = utc_now()
    previous = db.get(PasswordRecovery, user.id)
    if previous is not None and utc(previous.requested_at) > now - RECOVERY_COOLDOWN:
        db.rollback()
        return accepted
    code = secrets.token_urlsafe(32)
    digest = sha256(code.encode("ascii")).hexdigest()
    if previous is None:
        previous = PasswordRecovery(user_id=user.id)
        db.add(previous)
    previous.token_sha256 = digest
    previous.auth_version = user.auth_version
    previous.requested_at = now
    previous.expires_at = now + RECOVERY_LIFETIME
    db.commit()
    # Commit the challenge before sending. Delivery is best-effort; the
    # 202 is not proof that a message was sent or delivered.
    background.add_task(send_recovery_email, user.email, code)
    return accepted


@router.post("/password/recovery/finish", status_code=204)
def finish_recovery(payload: RecoveryFinish, request: Request, response: Response,
                    db: Session = Depends(session_dependency)):
    check_origin(request)
    require_recovery()
    invalid = HTTPException(400, "The recovery code is invalid or expired.")
    user = db.scalar(select(User).where(User.email == str(payload.email).casefold()))
    if user is None or user.role != "user":
        raise invalid
    try:
        lock_user(db, user)
    except HTTPException:
        raise invalid
    record = db.get(PasswordRecovery, user.id)
    digest = sha256(payload.code.encode("ascii")).hexdigest()
    if (record is None or record.auth_version != user.auth_version
            or utc(record.expires_at) <= utc_now()
            or not hmac.compare_digest(record.token_sha256, digest)):
        db.rollback()
        raise invalid
    if bcrypt.checkpw(password_input(payload.new_password), user.password_hash.encode()):
        db.rollback()
        raise HTTPException(422, "Choose a different password.")
    user.password_hash = bcrypt.hashpw(password_input(payload.new_password), bcrypt.gensalt(rounds=12)).decode()
    user.auth_version += 1
    db.delete(record)
    db.commit()
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")


def closure_view(record):
    if record is None:
        return {"status": "none"}
    return {"status": record.status, "requested_at": record.requested_at, "updated_at": record.updated_at}


@router.get("/closure-request")
def closure_status(user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    require_closure()
    return closure_view(db.get(AccountClosureRequest, user.id))


@router.post("/closure-request")
def change_closure(payload: ClosureAction, request: Request,
                   user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    require_closure()
    confirm_password(user, payload.current_password)
    lock_user(db, user)
    row = db.get(AccountClosureRequest, user.id)
    now = utc_now()
    if payload.confirmation == "REQUEST":
        if row is None:
            row = AccountClosureRequest(user_id=user.id, status="pending", requested_at=now, updated_at=now)
            db.add(row)
        elif row.status in {"pending", "in_review"}:
            result = closure_view(row)
            db.rollback()
            return result
        else:
            expected = row.status
            changed = db.execute(update(AccountClosureRequest).where(
                AccountClosureRequest.user_id == user.id, AccountClosureRequest.status == expected
            ).values(status="pending", requested_at=now, updated_at=now))
            if changed.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "Request status changed. Refresh and retry.")
            db.refresh(row)
    else:
        if row is None or row.status != "pending":
            db.rollback()
            raise HTTPException(409, "Only a pending request can be withdrawn.")
        changed = db.execute(update(AccountClosureRequest).where(
            AccountClosureRequest.user_id == user.id, AccountClosureRequest.status == "pending"
        ).values(status="withdrawn", updated_at=now))
        if changed.rowcount != 1:
            db.rollback()
            raise HTTPException(409, "Request status changed. Refresh and retry.")
        db.refresh(row)
    db.commit()
    return closure_view(row)


def require_admin(user):
    if user.role != "admin":
        raise HTTPException(403, "Administrative access required.")


@router.get("/admin/closure-requests")
def list_closures(status: Literal["pending", "withdrawn", "in_review", "resolved"] = "pending",
                  limit: int = Query(25, ge=1, le=50), offset: int = Query(0, ge=0, le=10000),
                  user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    require_closure()
    require_admin(user)
    rows = db.execute(select(AccountClosureRequest, User.email)
                      .join(User, AccountClosureRequest.user_id == User.id)
                      .where(AccountClosureRequest.status == status)
                      .order_by(AccountClosureRequest.requested_at, AccountClosureRequest.user_id)
                      .offset(offset).limit(limit + 1)).all()
    return {"items": [{"user_id": row.user_id, "email": email, **closure_view(row)}
                      for row, email in rows[:limit]], "has_more": len(rows) > limit}


@router.post("/admin/closure-requests/{user_id}")
def review_closure(user_id: UUID, payload: ClosureReview, request: Request,
                   user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    require_closure()
    require_admin(user)
    confirm_password(user, payload.current_password)
    lock_user(db, user)
    before, after = ("pending", "in_review") if payload.action == "review" else ("in_review", "resolved")
    changed = db.execute(update(AccountClosureRequest).where(
        AccountClosureRequest.user_id == str(user_id), AccountClosureRequest.status == before
    ).values(status=after, updated_at=utc_now()))
    if changed.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Request is missing or status does not permit this action.")
    row = db.get(AccountClosureRequest, str(user_id))
    db.commit()
    # Resolution records an operator review, not an automatic account or
    # payment deletion. Cancellation/retention are reviewed separately.
    return closure_view(row)
