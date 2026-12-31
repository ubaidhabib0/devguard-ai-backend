import os
import re
import secrets
from urllib.parse import unquote, urlsplit

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./devguard.db")
ENVIRONMENT = os.environ.get("DEVGUARD_ENV", "development").strip().lower()
if ENVIRONMENT not in {"development", "test", "staging", "production"}:
    raise RuntimeError("DEVGUARD_ENV must be development, test, staging or production.")
PRODUCTION = ENVIRONMENT == "production"
STAGING = ENVIRONMENT == "staging"
SECURE_TRANSPORT = PRODUCTION or STAGING
PUBLIC_ORIGIN = os.environ.get("PUBLIC_ORIGIN", "http://localhost:3000").rstrip("/")
JWT_SECRET = os.environ.get("JWT_SECRET") or ("" if SECURE_TRANSPORT else secrets.token_urlsafe(48))
parts = urlsplit(PUBLIC_ORIGIN)
if SECURE_TRANSPORT and (
    len(JWT_SECRET) < 32 or parts.scheme != "https" or not parts.hostname
    or parts.username or parts.password or parts.path or parts.query or parts.fragment
    or not DATABASE_URL.startswith("postgresql+psycopg://")
):
    raise RuntimeError("Staging and production require PostgreSQL, a 32+ character JWT secret and an HTTPS public origin.")
MAX_ARCHIVE = 15 * 1024 * 1024
FREE_ALLOWANCE = 10
PRO_ALLOWANCE = 100
WEB_RISK_API_KEY = os.environ.get("WEB_RISK_API_KEY", "")
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRICES = {
    term: os.environ.get(f"STRIPE_PRICE_{term.upper()}", "")
    for term in ("monthly", "yearly")
}
BILLING_PROVIDER = os.environ.get("BILLING_PROVIDER", "unconfigured").strip().lower()
SAFEPAY_ENV = os.environ.get("SAFEPAY_ENV", "").strip().lower()
if BILLING_PROVIDER not in {"unconfigured", "stripe", "safepay"}:
    raise RuntimeError("BILLING_PROVIDER must be unconfigured, stripe or safepay.")
if SAFEPAY_ENV not in {"", "sandbox", "production"}:
    raise RuntimeError("SAFEPAY_ENV must be sandbox or production.")
SAFEPAY_SECRET_KEY = os.environ.get("SAFEPAY_SECRET_KEY", "")
SAFEPAY_WEBHOOK_SECRET = os.environ.get("SAFEPAY_WEBHOOK_SECRET", "")


def enabled_flag(name):
    value = os.environ.get(name, "false").strip().lower()
    if value not in {"true", "false"}:
        raise RuntimeError(f"{name} must be true or false.")
    return value == "true"


SAFEPAY_LIVE_ENABLED = enabled_flag("SAFEPAY_LIVE_ENABLED")
STRIPE_LIVE_ENABLED = enabled_flag("STRIPE_LIVE_ENABLED")
if SAFEPAY_LIVE_ENABLED and not (
    PRODUCTION and BILLING_PROVIDER == "safepay" and SAFEPAY_ENV == "production"
):
    raise RuntimeError("Live Safepay requires an explicit production provider and environment.")
if STRIPE_LIVE_ENABLED and not (PRODUCTION and BILLING_PROVIDER == "stripe"):
    raise RuntimeError("Live Stripe requires the production Stripe provider.")
if BILLING_PROVIDER == "stripe":
    if PRODUCTION and (not STRIPE_LIVE_ENABLED or not STRIPE_SECRET_KEY.startswith(("sk_live_", "rk_live_"))):
        raise RuntimeError("Production Stripe requires separate live approval and a live key.")
    if not PRODUCTION and STRIPE_SECRET_KEY and not STRIPE_SECRET_KEY.startswith(("sk_test_", "rk_test_")):
        raise RuntimeError("Non-production Stripe requires a test key.")
if PRODUCTION and BILLING_PROVIDER == "safepay" and SAFEPAY_ENV != "production":
    raise RuntimeError("Production Safepay cannot use sandbox plans.")
if not PRODUCTION and BILLING_PROVIDER == "safepay" and SAFEPAY_ENV == "production":
    raise RuntimeError("Non-production Safepay cannot contact the live provider.")
SAFEPAY_PLANS = {
    term: os.environ.get(f"SAFEPAY_PLAN_{term.upper()}", "")
    for term in ("monthly", "yearly")
}

# The staging service must have its own database, secrets and HTTPS origin.
# The database name convention is a guardrail, not proof of credential isolation.
if STAGING:
    database_name = unquote(urlsplit(DATABASE_URL).path.removeprefix("/"))
    if not database_name.startswith("devguard_staging") or parts.hostname in {
        "devguard-ai-backend-ylat.onrender.com", "devguard-ai-frontend-seven.vercel.app",
    }:
        raise RuntimeError("Staging requires a separate named database and HTTPS origin.")
    if (BILLING_PROVIDER != "unconfigured" or SAFEPAY_ENV or SAFEPAY_LIVE_ENABLED
            or SAFEPAY_SECRET_KEY or SAFEPAY_WEBHOOK_SECRET or any(SAFEPAY_PLANS.values())
            or STRIPE_SECRET_KEY or STRIPE_WEBHOOK_SECRET or any(STRIPE_PRICES.values())
            or WEB_RISK_API_KEY):
        raise RuntimeError("Staging must not configure payments or external reputation credentials.")

# Explicit operator approval is required before enabling deletion. The feature
# only supports accounts without any recorded billing relationship.
ACCOUNT_DELETION_ENABLED = os.environ.get("DEVGUARD_ACCOUNT_DELETION_ENABLED", "false").strip().lower()
if ACCOUNT_DELETION_ENABLED not in {"true", "false"}:
    raise RuntimeError("DEVGUARD_ACCOUNT_DELETION_ENABLED must be true or false.")
ACCOUNT_DELETION_ENABLED = ACCOUNT_DELETION_ENABLED == "true"

# Lifecycle integrations require explicit operator approval and verified
# delivery credentials. No recovery code is returned to an HTTP client.
RECOVERY_ENABLED = enabled_flag("DEVGUARD_RECOVERY_ENABLED")
EMAIL_VERIFICATION_ENABLED = enabled_flag("DEVGUARD_EMAIL_VERIFICATION_ENABLED")
MFA_ENROLLMENT_ENABLED = enabled_flag("DEVGUARD_MFA_ENROLLMENT_ENABLED")
MFA_KEY = os.environ.get("DEVGUARD_MFA_KEY", "")
CLOSURE_REQUESTS_ENABLED = enabled_flag("DEVGUARD_CLOSURE_REQUESTS_ENABLED")
# Keep existing SMTP deployments compatible; HTTPS email works on free
# Render services. Provider endpoints are immutable, not user-configurable.
IDENTITY_MAIL_PROVIDER = os.environ.get("DEVGUARD_IDENTITY_MAIL_PROVIDER", "smtp").strip().lower()
RECOVERY_SMTP_HOST = os.environ.get("RECOVERY_SMTP_HOST", "")
RECOVERY_SMTP_USERNAME = os.environ.get("RECOVERY_SMTP_USERNAME", "")
RECOVERY_SMTP_PASSWORD = os.environ.get("RECOVERY_SMTP_PASSWORD", "")
RECOVERY_MAIL_FROM = os.environ.get("RECOVERY_MAIL_FROM", "")
IDENTITY_RESEND_API_KEY = os.environ.get("IDENTITY_RESEND_API_KEY", "")
IDENTITY_STAGING_RECIPIENT = os.environ.get("IDENTITY_STAGING_RECIPIENT", "")


def plain_mailbox(value):
    # Addresses only: reject display names, additional recipients, header
    # delimiters and whitespace. The provider separately verifies the sender.
    return bool(len(value) <= 254 and re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value
    ))


if IDENTITY_MAIL_PROVIDER not in {"smtp", "resend"}:
    raise RuntimeError("Identity mail provider must be smtp or resend.")
if RECOVERY_ENABLED or EMAIL_VERIFICATION_ENABLED:
    if not plain_mailbox(RECOVERY_MAIL_FROM):
        raise RuntimeError("Identity email requires a verified sender address.")
    if STAGING and not plain_mailbox(IDENTITY_STAGING_RECIPIENT):
        raise RuntimeError("Staging identity email requires one controlled recipient.")
    if IDENTITY_MAIL_PROVIDER == "smtp":
        if (not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", RECOVERY_SMTP_HOST)
                or not RECOVERY_SMTP_USERNAME or not RECOVERY_SMTP_PASSWORD
                or any("\r" in v or "\n" in v for v in (RECOVERY_SMTP_USERNAME, RECOVERY_SMTP_PASSWORD))):
            raise RuntimeError("Identity email requires protected SMTPS configuration.")
    elif not re.fullmatch(r"re_[A-Za-z0-9_-]{16,250}", IDENTITY_RESEND_API_KEY):
        raise RuntimeError("Identity email requires a protected Resend sending key.")


if MFA_ENROLLMENT_ENABLED or MFA_KEY:
    from cryptography.fernet import Fernet
    try:
        Fernet(MFA_KEY.encode("ascii"))
    except (ValueError, UnicodeError):
        raise RuntimeError("MFA requires a valid, separately protected Fernet key.") from None
