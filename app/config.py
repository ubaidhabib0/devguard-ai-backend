import os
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
SAFEPAY_LIVE_ENABLED = os.environ.get("SAFEPAY_LIVE_ENABLED", "false").strip().lower() == "true"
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
