"""Run staging mode against a dedicated disposable loopback PostgreSQL database.

This is a TLS integration check, not an internet deployment. Never point it at
a production database or a tunnel to real customer data.
"""
import base64
import json
import pyotp
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request

ROOT = Path(__file__).resolve().parents[1]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main():
    database = os.environ.get("DEVGUARD_STAGING_TEST_DATABASE_URL", "")
    parts = urlsplit(database)
    if (parts.scheme != "postgresql+psycopg" or parts.hostname != "127.0.0.1"
            or parts.path != "/devguard_staging_ci"):
        raise SystemExit("A dedicated disposable loopback devguard_staging_ci database is required.")
    with tempfile.TemporaryDirectory(prefix="devguard-staging-tls-") as folder:
        temp = Path(folder)
        certificate = temp / "local.crt"
        key = temp / "local.key"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(certificate)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        origin = f"https://127.0.0.1:{port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SAFEPAY_", "STRIPE_", "SHIELD_", "RECOVERY_", "DEVGUARD_MFA_"))}
        env.update(DEVGUARD_ENV="staging", DATABASE_URL=database, PUBLIC_ORIGIN=origin,
                   JWT_SECRET=secrets.token_urlsafe(48), BILLING_PROVIDER="unconfigured",
                   WEB_RISK_API_KEY="", SAFEPAY_LIVE_ENABLED="false",
                   DEVGUARD_ACCOUNT_DELETION_ENABLED="true", DEVGUARD_CLOSURE_REQUESTS_ENABLED="true",
                   DEVGUARD_RECOVERY_ENABLED="false", DEVGUARD_EMAIL_VERIFICATION_ENABLED="false",
                   DEVGUARD_MFA_ENROLLMENT_ENABLED="true",
                   DEVGUARD_MFA_KEY=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
        # Verify the generated test certificate by trust and hostname, without
        # disabling TLS verification or redirecting requests.
        context = ssl.create_default_context(cafile=str(certificate))
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
        with (temp / "server.log").open("w+") as log:
            server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app",
                                      "--host", "127.0.0.1", "--port", str(port),
                                      "--ssl-keyfile", str(key), "--ssl-certfile", str(certificate),
                                      "--no-access-log"], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                def request(path, *, method="GET", data=None, token=None, expected=200, browser=False):
                    headers = {"Accept": "application/json", "Cache-Control": "no-store"}
                    if data is not None:
                        headers["Content-Type"] = "application/json"
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                    if browser:
                        headers["Origin"] = origin
                    body = json.dumps(data).encode() if data is not None else None
                    try:
                        result = opener.open(Request(origin + "/api/v1" + path, data=body,
                                                     method=method, headers=headers), timeout=10)
                    except HTTPError as error:
                        result = error
                    with result:
                        assert result.status == expected, f"{method} {path}: expected {expected}, got {result.status}"
                        assert result.headers.get("Strict-Transport-Security") == "max-age=31536000"
                        assert result.headers.get("Cache-Control") == "no-store"
                        raw = result.read(1024 * 1024)
                        return json.loads(raw) if raw else {}, result.headers

                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        raise RuntimeError("Staging TLS process stopped before readiness.")
                    try:
                        healthy, _ = request("/health")
                        if healthy == {"status": "ok"}:
                            break
                    except (URLError, TimeoutError):
                        time.sleep(0.3)
                else:
                    raise RuntimeError("Staging TLS process did not become ready.")
                assert request("/environment")[0] == {"environment": "staging", "payments_disabled": True}
                credentials = {"email": f"tls-fixture-{secrets.token_hex(8)}@example.org",
                               "password": "Az7!" + secrets.token_urlsafe(24)}
                _, headers = request("/auth/register", method="POST", data={"name": "TLS fixture", **credentials},
                                     expected=201, browser=True)
                cookie = headers.get("Set-Cookie", "")
                assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
                token = request("/auth/login", method="POST", data=credentials)[0]["access_token"]
                assert request("/auth/me", token=token)[0]["email"] == credentials["email"]
                billing, _ = request("/billing/configuration", token=token)
                assert billing["provider"] == "unconfigured" and billing["checkout_enabled"] is False
                request("/billing/checkout?term=monthly", method="POST", token=token, expected=503)
                assert request("/auth/closure-request", token=token)[0]["status"] == "none"
                assert request("/auth/closure-request", method="POST", token=token,
                               data={"current_password": credentials["password"], "confirmation": "REQUEST"})[0]["status"] == "pending"
                assert request("/auth/closure-request", method="POST", token=token,
                               data={"current_password": credentials["password"], "confirmation": "WITHDRAW"})[0]["status"] == "withdrawn"
                request("/auth/password/recovery/start", method="POST", data={"email": credentials["email"]}, expected=503)
                identity, _ = request("/auth/identity", token=token)
                assert identity["mfa_enrollment_available"] and not identity["email_verified"]
                request("/auth/email/start", method="POST", token=token, data={}, expected=503)
                setup, _ = request("/auth/mfa/start", method="POST", token=token, data={"current_password":credentials["password"]})
                code = pyotp.TOTP(setup["secret"]).now()
                result, _ = request("/auth/mfa/confirm", method="POST", token=token,
                                    data={"current_password":credentials["password"], "code":code})
                request("/auth/me", token=token, expected=401)
                request("/auth/login", method="POST", data=credentials, expected=428)
                token = request("/auth/login", method="POST", data={**credentials,"mfa_code":result["backup_codes"][0]})[0]["access_token"]
                request("/auth/mfa/disable", method="POST", token=token, expected=204,
                        data={"current_password":credentials["password"],"code":result["backup_codes"][1]})
                token = request("/auth/login", method="POST", data=credentials)[0]["access_token"]
                request("/auth/delete-account", method="POST", token=token, expected=204,
                        data={"current_password": credentials["password"], "confirmation": "DELETE"})
                request("/auth/me", token=token, expected=401)
                request("/auth/login", method="POST", data=credentials, expected=401)
                print("PASS: migrated isolated PostgreSQL, verified TLS, staging environment proof, secure cookie, disabled checkout, bearer, closure, disabled recovery, MFA and deletion.", flush=True)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


if __name__ == "__main__":
    main()
