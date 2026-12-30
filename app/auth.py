from datetime import timedelta
from hashlib import sha256
from uuid import UUID
from typing import Annotated, Literal
import string

import bcrypt
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AfterValidator, BaseModel, EmailStr, Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import ACCOUNT_DELETION_ENABLED, FREE_ALLOWANCE, JWT_SECRET, SECURE_TRANSPORT, PRO_ALLOWANCE, PUBLIC_ORIGIN
from .db import Assessment, BillingSubscription, User, effective_tier, session_dependency, utc, utc_now

router = APIRouter(prefix="/auth", tags=["Authentication"])
COOKIE = "devguard_session"
TOKEN_SECONDS = 8 * 60 * 60
SHIELD_TOKEN_SECONDS = 15 * 60
SHIELD_SCOPE = "shield:phishing"
SHIELD_ORIGIN = "https://ubix-shield-web.onrender.com"
DUMMY = bcrypt.hashpw(b"devguard-timing-placeholder", bcrypt.gensalt(rounds=12))


class Login(BaseModel):
    email: EmailStr = Field(max_length=254)
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, min_length=1, max_length=64)


def check_password_classes(value: str) -> str:
    groups = (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation)
    if not all(any(character in group for character in value) for group in groups):
        raise ValueError("Include uppercase and lowercase letters, a digit and punctuation.")
    return value


# Only newly chosen passwords are subject to the composition rule.
NewPassword = Annotated[str, Field(min_length=6, max_length=128), AfterValidator(check_password_classes)]


class Registration(Login):
    name: str = Field(min_length=2, max_length=80)
    password: NewPassword


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: NewPassword


class AccountDeletion(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    confirmation: Literal["DELETE"]


def require_origin(request):
    if request.headers.get("origin") != PUBLIC_ORIGIN:
        raise HTTPException(403, "Request origin is not allowed.")


def password_input(password):
    # bcrypt accepts at most 72 bytes. This fixed-length encoding preserves
    # all characters in the existing password format; it is never stored.
    # Registration and reset persist only salted cost-12 bcrypt hashes.
    return sha256(password.encode()).hexdigest().encode("ascii")


def resolve_user(request: Request, db: Session = Depends(session_dependency)):
    authorization = request.headers.get("authorization", "")
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer":
            raise HTTPException(401, "Sign in to continue.")
    else:
        token = request.cookies.get(COOKIE)
        if token and request.method not in {"GET", "HEAD", "OPTIONS"}:
            require_origin(request)
    try:
        claims = jwt.decode(token or "", JWT_SECRET, algorithms=["HS256"], audience="devguard-api", issuer="devguard", options={"require": ["sub", "exp", "iat", "ver"]})
        scope = claims.get("scope")
        if scope is not None:
            path = request.url.path
            allowed = request.method == "POST" and path == "/api/v1/assessments/phishing"
            if request.method == "GET" and path.startswith("/api/v1/assessments/"):
                try:
                    UUID(path.removeprefix("/api/v1/assessments/"))
                    allowed = True
                except ValueError:
                    pass
            if scope != SHIELD_SCOPE or not authorization or not allowed:
                raise HTTPException(403, "This token is limited to Shield phishing assessments.")
            request.state.shield_phishing_only = True
        user = db.get(User, claims["sub"])
        if user is not None and (type(claims["ver"]) is not int or claims["ver"] != user.auth_version):
            user = None
    except jwt.InvalidTokenError:
        user = None
    if user is None:
        raise HTTPException(401, "Sign in to continue.", headers={"WWW-Authenticate": "Bearer"})
    return user


def allowance_for(tier):
    return PRO_ALLOWANCE if tier == "pro" else FREE_ALLOWANCE


def profile(user):
    tier = effective_tier(user)
    reset = utc(user.quota_window_started_at) + timedelta(days=30)
    return {
        "id": user.id, "name": user.name, "email": user.email, "role": user.role, "subscription_tier": tier,
        "scans_used": user.scans_used if utc_now() < reset else 0,
        "scan_limit": allowance_for(tier), "quota_resets_at": reset, "pro_until": user.pro_until,
        "billing_customer": bool(user.stripe_customer), "email_verified": user.email_verified_at is not None,
    }


def issue_token(user, *, shield=False):
    now = utc_now()
    seconds = SHIELD_TOKEN_SECONDS if shield else TOKEN_SECONDS
    claims = {"sub": user.id, "ver": user.auth_version, "iat": now, "exp": now + timedelta(seconds=seconds), "aud": "devguard-api", "iss": "devguard"}
    if shield:
        claims["scope"] = SHIELD_SCOPE
    return jwt.encode(claims, JWT_SECRET, algorithm="HS256")


def authenticate(payload, db):
    user = db.scalar(select(User).where(User.email == str(payload.email).casefold()))
    encoded = user.password_hash.encode() if user else DUMMY
    valid = bcrypt.checkpw(password_input(payload.password), encoded)
    if not user or not valid:
        raise HTTPException(401, "Email or password is incorrect.")
    from .identity import enforce_mfa
    enforce_mfa(db, user, payload.mfa_code)
    return user


def set_session(response, user):
    response.set_cookie(COOKIE, issue_token(user), max_age=TOKEN_SECONDS, httponly=True, secure=SECURE_TRANSPORT, samesite="lax", path="/api")
    return profile(user)


@router.post("/register", status_code=201)
def register(payload: Registration, request: Request, response: Response, db: Session = Depends(session_dependency)):
    if "origin" in request.headers or COOKIE in request.cookies:
        require_origin(request)
    name = payload.name.strip()
    if len(name) < 2:
        raise HTTPException(422, "Enter a name with at least two characters.")
    user = User(name=name, email=str(payload.email).casefold(), password_hash=bcrypt.hashpw(password_input(payload.password), bcrypt.gensalt(rounds=12)).decode())
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "An account with this email already exists.") from exc
    return set_session(response, user) if "origin" in request.headers else profile(user)


@router.post("/login")
def login(payload: Login, db: Session = Depends(session_dependency)):
    return {"access_token": issue_token(authenticate(payload, db)), "token_type": "bearer"}


@router.post("/shield/login")
def login_shield(payload: Login, request: Request, db: Session = Depends(session_dependency)):
    # Native clients do not send Origin; browser clients must use the approved application.
    origin = request.headers.get("origin")
    if origin is not None and origin != SHIELD_ORIGIN:
        raise HTTPException(403, "Request origin is not allowed.")
    if COOKIE in request.cookies:
        raise HTTPException(403, "Use bearer-only Shield sign-in.")
    return {"access_token": issue_token(authenticate(payload, db), shield=True),
            "token_type": "bearer", "expires_in": SHIELD_TOKEN_SECONDS}


@router.post("/session/login")
def login_session(payload: Login, request: Request, response: Response, db: Session = Depends(session_dependency)):
    require_origin(request)
    return set_session(response, authenticate(payload, db))


@router.post("/session/logout", status_code=204)
def logout_session(request: Request, response: Response, db: Session = Depends(session_dependency)):
    require_origin(request)
    revoke_sessions(request, db)
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")


def revoke_sessions(request, db):
    try:
        user = resolve_user(request, db)
    except HTTPException as exc:
        # An expired or already revoked session is idempotent. Scope violations
        # must still be rejected, including Shield-only bearer credentials.
        if exc.status_code != 401:
            raise
    else:
        db.execute(update(User).where(User.id == user.id, User.auth_version == user.auth_version)
                   .values(auth_version=User.auth_version + 1))
        db.commit()


@router.post("/native/logout-all", status_code=204)
def logout_native(request: Request, db: Session = Depends(session_dependency)):
    # This route is for explicit native bearer revocation only. It must never
    # authenticate a browser cookie or accept a cross-origin browser request.
    if "origin" in request.headers or COOKIE in request.cookies:
        raise HTTPException(403, "Use the web session sign-out instead.")
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(401, "Sign in to continue.")
    revoke_sessions(request, db)


@router.post("/password", status_code=204)
def change_password(payload: PasswordChange, request: Request, response: Response,
                    user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    # Browser callers must be same-origin even if they attach a bearer.
    # resolve_user already refuses scoped Shield tokens on this route.
    if "origin" in request.headers or COOKIE in request.cookies:
        require_origin(request)
    if not bcrypt.checkpw(password_input(payload.current_password), user.password_hash.encode()):
        raise HTTPException(403, "The current password is incorrect.")
    if payload.current_password == payload.new_password:
        raise HTTPException(422, "Choose a different password.")
    replacement = bcrypt.hashpw(password_input(payload.new_password), bcrypt.gensalt(rounds=12)).decode()
    # A concurrent logout or password change must not overwrite another update.
    changed = db.execute(
        update(User).where(User.id == user.id, User.auth_version == user.auth_version)
        .values(password_hash=replacement, auth_version=User.auth_version + 1)
    )
    if changed.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Your session changed. Sign in again and retry.")
    db.commit()
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")


@router.post("/delete-account", status_code=204)
def delete_account(payload: AccountDeletion, request: Request, response: Response,
                   user: User = Depends(resolve_user), db: Session = Depends(session_dependency)):
    if "origin" in request.headers or COOKIE in request.cookies:
        require_origin(request)
    if not ACCOUNT_DELETION_ENABLED:
        raise HTTPException(503, "Account deletion is not enabled. Contact the service operator.")
    if not bcrypt.checkpw(password_input(payload.current_password), user.password_hash.encode()):
        raise HTTPException(403, "The current password is incorrect.")
    # Acquire the same user row lock used by checkout and quota consumption.
    # A guarded write also serializes SQLite test transactions. A stale
    # credential cannot close a newly changed account.
    locked = db.execute(update(User).where(User.id == user.id, User.auth_version == user.auth_version)
                        .values(auth_version=User.auth_version + 1))
    if locked.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Your session changed. Sign in again and retry.")
    db.refresh(user)
    linked = db.scalar(select(BillingSubscription.id).where(BillingSubscription.user_id == user.id).limit(1))
    if (user.role != "user" or user.subscription_tier != "free" or user.pro_until is not None
            or user.stripe_customer is not None or linked is not None):
        db.rollback()
        raise HTTPException(409, "This account requires an operator-reviewed closure to preserve billing or administrative records.")
    active = db.scalar(select(Assessment.id).where(
        Assessment.user_id == user.id, Assessment.status.in_(("pending", "processing"))).limit(1))
    if active is not None:
        db.rollback()
        raise HTTPException(409, "Wait for active assessments to finish before deleting your account.")
    # Foreign keys cascade existing owned assessments, but the billing guard
    # above prevents any payment records from being removed.
    db.delete(user)
    db.commit()
    response.delete_cookie(COOKIE, path="/api", secure=SECURE_TRANSPORT, httponly=True, samesite="lax")


@router.get("/me")
def me(user: User = Depends(resolve_user)):
    return profile(user)
