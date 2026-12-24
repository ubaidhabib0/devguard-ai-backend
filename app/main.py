import asyncio
import logging
import re
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from . import assessments, auth, billing, lifecycle, identity
from .archive import ScanError
from .config import ENVIRONMENT, SECURE_TRANSPORT, STAGING
from .db import Session
from .queue import process_one

log = logging.getLogger(__name__)
requests_by_route = OrderedDict()


async def worker(stop):
    while not stop.is_set():
        try:
            if await run_in_threadpool(process_one):
                continue
        except Exception as exc:
            log.error("Assessment worker database operation failed: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.6)
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(_):
    stop = asyncio.Event()
    task = asyncio.create_task(worker(stop))
    yield
    stop.set()
    await task


app = FastAPI(title="DevGuard AI", version="1.2.0", lifespan=lifespan)
for router in (auth.router, assessments.router, billing.router, lifecycle.router, identity.router):
    app.include_router(router, prefix="/api/v1")


class ShieldCORSMiddleware(CORSMiddleware):
    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")

        allowed_path = (
            path in {"/api/v1/assessments/phishing", "/api/v1/auth/shield/login"}
            or re.fullmatch(
                r"/api/v1/assessments/[0-9a-fA-F-]{36}",
                path
            ) is not None
        )

        if scope["type"] == "http" and allowed_path:
            await super().__call__(scope, receive, send)
        else:
            await self.app(scope, receive, send)


app.add_middleware(
    ShieldCORSMiddleware,
    allow_origins=[
        "https://ubix-shield-web.onrender.com"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)



def security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if SECURE_TRANSPORT:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path.rstrip("/")
    rate_path = "/api/v1/auth/admin/closure-requests/*" if path.startswith("/api/v1/auth/admin/closure-requests/") else path
    limits = {"/api/v1/auth/register": 8, "/api/v1/auth/login": 20, "/api/v1/auth/session/login": 20, "/api/v1/auth/shield/login": 8, "/api/v1/auth/password": 5, "/api/v1/auth/delete-account": 5, "/api/v1/auth/password/recovery/start": 5, "/api/v1/auth/password/recovery/finish": 8, "/api/v1/auth/closure-request": 5, "/api/v1/auth/admin/closure-requests/*": 5, "/api/v1/auth/native/logout-all": 20, "/api/v1/auth/email/start": 5, "/api/v1/auth/email/finish": 8, "/api/v1/auth/mfa/start": 5, "/api/v1/auth/mfa/confirm": 8, "/api/v1/auth/mfa/disable": 5}
    if request.method == "POST" and (rate_path in limits or path.startswith("/api/v1/assessments/") or path.startswith("/api/v1/auth/admin/closure-requests/") or path in {"/api/v1/billing/checkout", "/api/v1/billing/portal", "/api/v1/billing/sync", "/api/v1/billing/cancel"}):
        key = (request.client.host if request.client else "unknown", rate_path)
        now = time.monotonic()
        window = requests_by_route.setdefault(key, deque())
        requests_by_route.move_to_end(key)
        if len(requests_by_route) > 2048:
            requests_by_route.popitem(last=False)
        while window and window[0] <= now - 60:
            window.popleft()
        if len(window) >= limits.get(rate_path, 25):
            return security_headers(JSONResponse({"detail": "Too many requests. Try again in a minute."}, status_code=429, headers={"Retry-After": "60"}))
        window.append(now)
        if path != "/api/v1/assessments/zip":
            payload = bytearray()
            async for chunk in request.stream():
                if len(payload) + len(chunk) > 32768:
                    return security_headers(JSONResponse({"detail": "The request exceeds the allowed size."}, status_code=413))
                payload.extend(chunk)
            request._body = bytes(payload)
    response = await call_next(request)
    return security_headers(response)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, __: RequestValidationError):
    # FastAPI's default validation response can include rejected input values
    # (including credentials or private scan data). Do not echo them.
    return JSONResponse({"detail": "Invalid request data."}, status_code=422)


@app.exception_handler(ScanError)
async def invalid_scan(_: Request, error: ScanError):
    return JSONResponse({"detail": str(error)}, status_code=422)


@app.get("/")
def root():
    return {"service": "DevGuard AI", "docs": "/docs"}


@app.get("/api/v1/environment")
def environment():
    # A staging client checks this before transmitting any account data.
    # No credentials, build metadata, host names or database names are exposed.
    return {"environment": ENVIRONMENT, "payments_disabled": STAGING}


@app.get("/health")
@app.get("/api/v1/health")
def health(response: Response):
    try:
        with Session() as db:
            db.execute(text("SELECT 1 FROM assessments LIMIT 1"))
            # A reachable database is not ready if the auth migration has not been applied.
            db.execute(text("SELECT auth_version FROM users LIMIT 1"))
            db.execute(text("SELECT last_event_created_ns FROM billing_subscriptions LIMIT 1"))
            db.execute(text("SELECT event_id FROM billing_events LIMIT 1"))
            db.execute(text("SELECT token_sha256 FROM password_recovery LIMIT 1"))
            db.execute(text("SELECT status FROM account_closure_requests LIMIT 1"))
            db.execute(text("SELECT email_verified_at FROM users LIMIT 1"))
            db.execute(text("SELECT token_sha256 FROM email_verification LIMIT 1"))
            db.execute(text("SELECT enabled FROM account_mfa LIMIT 1"))
    except Exception:
        response.status_code = 503
        return {"status": "database_unavailable"}
    return {"status": "ok"}


if STAGING:
    @app.get("/staging/inbox-check", include_in_schema=False)
    def inbox_check():
        from pathlib import Path
        import secrets
        nonce = secrets.token_urlsafe(24)
        page = Path(__file__).with_name("inbox_check.html").read_text(encoding="utf8")
        return Response(page.replace("__NONCE__", nonce), media_type="text/html", headers={
            "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        })
