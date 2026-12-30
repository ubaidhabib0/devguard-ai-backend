"""Email proof and TOTP MFA; provider credentials and secrets never reach logs."""
from datetime import timedelta
from hashlib import sha256
import hmac
import re
import secrets
import time

from cryptography.fernet import Fernet, InvalidToken
import pyotp
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .auth import COOKIE, resolve_user
from .config import EMAIL_VERIFICATION_ENABLED, MFA_ENROLLMENT_ENABLED, MFA_KEY, SECURE_TRANSPORT
from .db import AccountMfa, EmailVerification, User, session_dependency, utc, utc_now
from .lifecycle import check_origin, confirm_password, lock_user, send_identity_email

router = APIRouter(prefix="/auth", tags=["Identity security"])
STEP = 30
MAX_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=5)


class VerifyEmail(BaseModel):
    code: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class MfaPassword(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)


class MfaAction(MfaPassword):
    code: str = Field(min_length=1, max_length=64)


def digest(value):
    return sha256(value.encode("ascii")).hexdigest()


def cipher():
    if not MFA_KEY:
        raise HTTPException(503, "Authenticator service is temporarily unavailable.")
    try:
        return Fernet(MFA_KEY.encode("ascii"))
    except (ValueError, UnicodeError):
        raise HTTPException(503, "Authenticator service is temporarily unavailable.") from None


def load_secret(record):
    try:
        plaintext = cipher().decrypt(record.encrypted_secret.encode("ascii")).decode("ascii")
        user_id, secret = plaintext.split(":", 1)
        if user_id != record.user_id or not re.fullmatch(r"[A-Z2-7]{32}", secret):
            raise ValueError()
        return secret
    except (InvalidToken, ValueError, UnicodeError):
        raise HTTPException(503, "Authenticator service is temporarily unavailable.") from None


def require_unlocked(db, record):
    if record.locked_until is not None:
        if utc(record.locked_until) > utc_now():
            db.rollback()
            raise HTTPException(429, "Authenticator attempts are temporarily limited. Try again later.")
        record.locked_until = None
        record.failed_attempts = 0


def consume_factor(db, record, code, *, allow_backup):
    """Caller holds the user lock; persist replay/lockout state before issuing a session."""
    require_unlocked(db, record)
    secret = load_secret(record)
    step = int(time.time()) // STEP
    totp = pyotp.TOTP(secret, digits=6, interval=STEP)
    matched_step = None
    if re.fullmatch(r"[0-9]{6}", code):
        for candidate in (step + 1, step, step - 1):
            if candidate > record.last_step and hmac.compare_digest(totp.at(candidate * STEP), code):
                matched_step = candidate
                break
    backup = None
    if allow_backup and re.fullmatch(r"[A-Za-z0-9_-]{24}", code):
        candidate_digest = digest(code)
        backup = next((value for value in record.backup_digests
                       if hmac.compare_digest(value, candidate_digest)), None)
    if matched_step is None and backup is None:
        record.failed_attempts += 1
        if record.failed_attempts >= MAX_ATTEMPTS:
            record.locked_until = utc_now() + LOCK_DURATION
        db.commit()
        raise HTTPException(401, "The authenticator or backup code is invalid or already used.")
    if matched_step is not None:
        record.last_step = matched_step
    if backup is not None:
        record.backup_digests = [value for value in record.backup_digests if value != backup]
    record.failed_attempts = 0
    record.locked_until = None


def enforce_mfa(db, user, code):
    # A stale password-only login from before enrollment can only receive a
    # token bearing the old auth_version, which resolve_user rejects.
    record = db.get(AccountMfa, user.id)
    if record is None or not record.enabled:
        return
    if not code:
        raise HTTPException(428, "Enter your authenticator or unused backup code.")
    lock_user(db, user)
    db.refresh(record)
    if not record.enabled:
        db.rollback()
        raise HTTPException(409, "Your account security changed. Sign in again.")
    consume_factor(db, record, code, allow_backup=True)
    db.commit()


@router.get("/identity")
def identity_status(user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    record = db.get(AccountMfa, user.id)
    enabled = bool(record and record.enabled)
    return {"email_verified": user.email_verified_at is not None,
            "email_verification_available": EMAIL_VERIFICATION_ENABLED,
            "mfa_enabled": enabled, "mfa_enrollment_available": MFA_ENROLLMENT_ENABLED,
            "backup_codes_remaining": len(record.backup_digests) if enabled else 0}


@router.post("/email/start", status_code=202)
def email_start(request: Request, background: BackgroundTasks,
                user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    if not EMAIL_VERIFICATION_ENABLED:
        raise HTTPException(503, "Email verification is unavailable.")
    lock_user(db, user)
    accepted = {"status": "accepted"}
    if user.email_verified_at is not None:
        db.rollback()
        return accepted
    now = utc_now()
    record = db.get(EmailVerification, user.id)
    if record is not None and utc(record.requested_at) > now - timedelta(minutes=2):
        db.rollback()
        return accepted
    code = secrets.token_urlsafe(32)
    if record is None:
        record = EmailVerification(user_id=user.id)
        db.add(record)
    record.token_sha256 = digest(code)
    record.auth_version = user.auth_version
    record.requested_at = now
    record.expires_at = now + timedelta(minutes=15)
    db.commit()
    background.add_task(send_identity_email, user.email, "DevGuard AI email verification",
                        f"Verify your DevGuard email using this code within 15 minutes:\n{code}\n"
                        "Ignore this email if you did not request verification.")
    return accepted


@router.post("/email/finish", status_code=204)
def email_finish(payload: VerifyEmail, request: Request,
                 user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    if not EMAIL_VERIFICATION_ENABLED:
        raise HTTPException(503, "Email verification is unavailable.")
    lock_user(db, user)
    record = db.get(EmailVerification, user.id)
    if (record is None or record.auth_version != user.auth_version
            or utc(record.expires_at) <= utc_now() or not hmac.compare_digest(record.token_sha256, digest(payload.code))):
        db.rollback()
        raise HTTPException(400, "The verification code is invalid or expired.")
    user.email_verified_at = utc_now()
    db.delete(record)
    db.commit()


@router.post("/mfa/start")
def mfa_start(payload: MfaPassword, request: Request,
              user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    if not MFA_ENROLLMENT_ENABLED:
        raise HTTPException(503, "Authenticator enrollment is unavailable.")
    confirm_password(user, payload.current_password)
    lock_user(db, user)
    record = db.get(AccountMfa, user.id)
    if record is not None and record.enabled:
        db.rollback()
        raise HTTPException(409, "An authenticator is already enabled.")
    if record is None:
        record = AccountMfa(user_id=user.id)
        db.add(record)
    secret = pyotp.random_base32()
    record.encrypted_secret = cipher().encrypt(f"{user.id}:{secret}".encode("ascii")).decode("ascii")
    record.enabled = False
    record.enrollment_version = user.auth_version
    record.enrollment_expires_at = utc_now() + timedelta(minutes=10)
    record.last_step = -1
    record.backup_digests = []
    record.failed_attempts = 0
    record.locked_until = None
    db.commit()
    return {"secret": secret, "expires_in": 600, "issuer": "UBIX DevGuard AI", "account": user.email}


@router.post("/mfa/confirm")
def mfa_confirm(payload: MfaAction, request: Request, response: Response,
                user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    if not MFA_ENROLLMENT_ENABLED:
        raise HTTPException(503, "Authenticator enrollment is unavailable.")
    confirm_password(user, payload.current_password)
    lock_user(db, user)
    record = db.get(AccountMfa, user.id)
    if (record is None or record.enabled or record.enrollment_version != user.auth_version
            or utc(record.enrollment_expires_at) <= utc_now()):
        db.rollback()
        raise HTTPException(409, "Start a new authenticator enrollment.")
    consume_factor(db, record, payload.code, allow_backup=False)
    codes = [secrets.token_urlsafe(18) for _ in range(8)]
    record.backup_digests = [digest(code) for code in codes]
    record.enabled = True
    user.auth_version += 1
    db.commit()
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")
    return {"backup_codes": codes}


@router.post("/mfa/disable", status_code=204)
def mfa_disable(payload: MfaAction, request: Request, response: Response,
                user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    check_origin(request)
    confirm_password(user, payload.current_password)
    lock_user(db, user)
    record = db.get(AccountMfa, user.id)
    if record is None or not record.enabled:
        db.rollback()
        raise HTTPException(409, "No active authenticator exists.")
    consume_factor(db, record, payload.code, allow_backup=True)
    db.delete(record)
    user.auth_version += 1
    db.commit()
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")
