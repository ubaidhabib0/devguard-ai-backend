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
