import os
import secrets
from urllib.parse import urlsplit

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./devguard.db")
ENVIRONMENT = os.environ.get("DEVGUARD_ENV", "development").strip().lower()
if ENVIRONMENT not in {"development", "test", "production"}:
    raise RuntimeError("DEVGUARD_ENV must be development, test or production.")
PRODUCTION = ENVIRONMENT == "production"
PUBLIC_ORIGIN = os.environ.get("PUBLIC_ORIGIN", "http://localhost:3000").rstrip("/")
JWT_SECRET = os.environ.get("JWT_SECRET") or ("" if PRODUCTION else secrets.token_urlsafe(48))
parts = urlsplit(PUBLIC_ORIGIN)
if PRODUCTION and (
    len(JWT_SECRET) < 32 or parts.scheme != "https" or not parts.hostname
    or parts.username or parts.password or parts.path or parts.query or parts.fragment
    or not DATABASE_URL.startswith("postgresql+psycopg://")
):
    raise RuntimeError("Production requires PostgreSQL, a 32+ character JWT secret and an HTTPS public origin.")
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
