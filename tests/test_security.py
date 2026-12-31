"""Security regression tests use the same isolated database as the flow suite."""
import os
import subprocess
import sys
import unittest

import bcrypt
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

# test_app initializes DATABASE_URL before importing application modules.
from test_app import app, engine

import jwt
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import COOKIE, password_input
from app.config import JWT_SECRET
from app.db import Assessment, Base, BillingSubscription, Session, User, utc_now
from app.main import requests_by_route
from app.queue import process_one
from app.archive import ScanError


class AuthenticationSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def setUp(self):
        requests_by_route.clear()
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.origin = {"Origin": "http://testserver"}
        self.credentials = {
            "email": f"security-{uuid4().hex}@example.org",
            "password": "security-test-password-123A7!",
        }

    def register(self):
        response = self.client.post("/api/v1/auth/register", headers=self.origin,
                                    json={"name": "Security Reviewer", **self.credentials})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def test_password_storage_uses_salted_bcrypt_and_keeps_long_suffix(self):
        password = "Ab1!" + "x" * 118 + "!end"
        self.credentials["password"] = password
        self.register()
        with Session() as db:
            user = db.scalar(select(User).where(User.email == self.credentials["email"]))
            self.assertIsNotNone(user)
            encoded = user.password_hash.encode()
        self.assertTrue(encoded.startswith(b"$2b$12$"))
        self.assertNotEqual(encoded, password_input(password))
        self.assertTrue(bcrypt.checkpw(password_input(password), encoded))
        self.assertFalse(bcrypt.checkpw(password_input(password[:-1] + "X"), encoded))
        self.assertNotEqual(encoded, bcrypt.hashpw(password_input(password), bcrypt.gensalt(rounds=12)))

    def test_logout_revokes_copied_cookie_and_bearer_and_allows_new_login(self):
        self.register()
        copied_token = self.client.cookies.get(COOKIE)
        self.assertEqual(self.client.post("/api/v1/auth/session/logout", headers=self.origin).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {copied_token}"}).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Cookie": f"{COOKIE}={copied_token}"}).status_code, 401)
        login = self.client.post("/api/v1/auth/session/login", headers=self.origin, json=self.credentials)
        self.assertEqual(login.status_code, 200, login.text)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        # Replaying an older logout must not invalidate the newly issued session.
        with TestClient(app) as stale:
            self.assertEqual(stale.post("/api/v1/auth/session/logout", headers={**self.origin, "Authorization": f"Bearer {copied_token}"}).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)

    def test_native_logout_all_requires_bearer_and_revokes_web_and_native_sessions(self):
        self.register()
        cookie = self.client.cookies.get(COOKIE)
        path = "/api/v1/auth/native/logout-all"
        self.assertEqual(self.client.post(path).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        with TestClient(app) as native:
            self.assertEqual(native.post(path).status_code, 401)
            token = native.post("/api/v1/auth/login", json=self.credentials).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            self.assertEqual(native.post(path, headers={**headers, "Origin": "https://foreign.example"}).status_code, 403)
            scoped = native.post("/api/v1/auth/shield/login", json=self.credentials).json()["access_token"]
            self.assertEqual(native.post(path, headers={"Authorization": f"Bearer {scoped}"}).status_code, 403)
            self.assertEqual(native.get("/api/v1/auth/me", headers=headers).status_code, 200)
            self.assertEqual(native.post(path, headers=headers).status_code, 204)
            self.assertEqual(native.get("/api/v1/auth/me", headers=headers).status_code, 401)
            self.assertEqual(native.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {cookie}"}).status_code, 401)
            new = native.post("/api/v1/auth/login", json=self.credentials).json()["access_token"]
            self.assertEqual(native.post(path, headers=headers).status_code, 204)
            self.assertEqual(native.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new}"}).status_code, 200)

    def test_password_policy_for_all_new_credentials(self):
        from app.auth import Login, Registration, PasswordChange
        from app.lifecycle import RecoveryFinish
        from pydantic import ValidationError
        email = "fixture@example.org"
        self.assertEqual(Login(email=email, password="legacy").password, "legacy")
        for make in (
            lambda value: Registration(name="Test", email=email, password=value),
            lambda value: PasswordChange(current_password="legacy", new_password=value),
            lambda value: RecoveryFinish(email=email, code="a"*43, new_password=value),
        ):
            for valid in ("Ab1!yz", "Aa7_" + "x"*124):
                make(valid)
            for invalid in ("Aa1!x", "abcdef1!", "ABCDEF1!", "Abcdef!", "Abcdef1", "Abcde1 ", "Aa7_" + "x"*125):
                with self.assertRaises(ValidationError):
                    make(invalid)

    def test_password_change_requires_current_password_and_revokes_all_sessions(self):
        self.register()
        old_cookie = self.client.cookies.get(COOKIE)
        route = "/api/v1/auth/password"
        replacement = "new-fixture-password-456A7!"
        payload = {"current_password": self.credentials["password"], "new_password": replacement}
        with TestClient(app) as native:
            login = native.post("/api/v1/auth/login", json=self.credentials)
            self.assertEqual(login.status_code, 200)
            bearer = {"Authorization": f"Bearer {login.json()['access_token']}"}
            scoped = native.post("/api/v1/auth/shield/login", json=self.credentials).json()["access_token"]
            self.assertEqual(native.post(route, json=payload, headers={"Authorization": f"Bearer {scoped}"}).status_code, 403)
            self.assertEqual(self.client.post(route, json=payload).status_code, 403)
            self.assertEqual(native.post(route, json=payload, headers={**bearer, "Origin": "https://foreign.example"}).status_code, 403)
            wrong = native.post(route, json={**payload, "current_password": "wrong-fixture-value"}, headers=bearer)
            self.assertEqual(wrong.status_code, 403)
            self.assertNotIn("wrong-fixture-value", wrong.text)
            self.assertEqual(native.get("/api/v1/auth/me", headers=bearer).status_code, 200)
            result = native.post(route, json=payload, headers=bearer)
            self.assertEqual(result.status_code, 204, result.text)
            self.assertEqual(native.get("/api/v1/auth/me", headers=bearer).status_code, 401)
            self.assertEqual(native.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {old_cookie}"}).status_code, 401)
            self.assertEqual(native.post("/api/v1/auth/login", json=self.credentials).status_code, 401)
            self.assertEqual(native.post("/api/v1/auth/login", json={**self.credentials, "password": replacement}).status_code, 200)

    def test_browser_password_change_requires_origin_and_clears_cookie(self):
        self.register()
        path = "/api/v1/auth/password"
        data = {"current_password": self.credentials["password"], "new_password": "new-browser-fixture-456A7!"}
        self.assertEqual(self.client.post(path, json={**data, "new_password": "short"}, headers=self.origin).status_code, 422)
        self.assertEqual(self.client.post(path, json={**data, "new_password": data["current_password"]}, headers=self.origin).status_code, 422)
        response = self.client.post(path, json=data, headers=self.origin)
        self.assertEqual(response.status_code, 204)
        self.assertIn("Max-Age=0", response.headers["set-cookie"])
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    @patch("app.auth.ACCOUNT_DELETION_ENABLED", True)
    def test_delete_unbilled_account_requires_confirmation_and_removes_only_owned_data(self):
        owner = self.register()["id"]
        copied = self.client.cookies.get(COOKIE)
        with Session() as db:
            other = User(name="Other account", email=f"other-{uuid4().hex}@example.org", password_hash="unused")
            db.add(other)
            db.flush()
            mine = Assessment(user_id=owner, source_type="zip", project_name="owned", source_reference="fixture.zip", status="completed")
            theirs = Assessment(user_id=other.id, source_type="zip", project_name="other", source_reference="other.zip", status="completed")
            db.add_all([mine, theirs])
            db.commit()
            mine_id, their_id = mine.id, theirs.id
        route = "/api/v1/auth/delete-account"
        data = {"current_password": self.credentials["password"], "confirmation": "DELETE"}
        self.assertEqual(self.client.post(route, json=data).status_code, 403)
        self.assertEqual(self.client.post(route, headers=self.origin, json={**data, "confirmation": "cancel"}).status_code, 422)
        self.assertEqual(self.client.post(route, headers=self.origin, json={**data, "current_password": "wrong"}).status_code, 403)
        self.assertEqual(self.client.post(route, headers=self.origin, json=data).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {copied}"}).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/login", json=self.credentials).status_code, 401)
        with Session() as db:
            self.assertIsNone(db.get(User, owner))
            self.assertIsNone(db.get(Assessment, mine_id))
            self.assertIsNotNone(db.get(Assessment, their_id))

    @patch("app.auth.ACCOUNT_DELETION_ENABLED", True)
    def test_deletion_preserves_billing_active_scans_and_scope_boundary(self):
        owner = self.register()["id"]
        route = "/api/v1/auth/delete-account"
        data = {"current_password": self.credentials["password"], "confirmation": "DELETE"}
        with TestClient(app) as native:
            scoped = native.post("/api/v1/auth/shield/login", json=self.credentials).json()["access_token"]
            self.assertEqual(native.post(route, json=data, headers={"Authorization": f"Bearer {scoped}"}).status_code, 403)
        with Session() as db:
            scan = Assessment(user_id=owner, source_type="zip", project_name="active", source_reference="fixture.zip", status="pending")
            db.add(scan)
            db.commit()
            scan_id = scan.id
        self.assertEqual(self.client.post(route, headers=self.origin, json=data).status_code, 409)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        with Session() as db:
            db.get(Assessment, scan_id).status = "failed"
            billing = BillingSubscription(user_id=owner, provider="safepay", environment="sandbox", plan_id="plan_fixture", term="monthly", unit_amount=599, currency="USD", status="cancelled")
            db.add(billing)
            db.commit()
            billing_id = billing.id
        self.assertEqual(self.client.post(route, headers=self.origin, json=data).status_code, 409)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        with Session() as db:
            self.assertIsNotNone(db.get(User, owner))
            self.assertIsNotNone(db.get(BillingSubscription, billing_id))

    @patch("app.auth.ACCOUNT_DELETION_ENABLED", False)
    def test_deletion_disabled_by_default_and_environment_marker(self):
        self.register()
        data = {"current_password": self.credentials["password"], "confirmation": "DELETE"}
        self.assertEqual(self.client.post("/api/v1/auth/delete-account", headers=self.origin, json=data).status_code, 503)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/environment").json(), {"environment": "test", "payments_disabled": True})
        with patch("app.main.ENVIRONMENT", "staging"), patch("app.main.STAGING", True), patch("app.main.SECURE_TRANSPORT", True):
            proof = self.client.get("/api/v1/environment")
            self.assertEqual(proof.json(), {"environment": "staging", "payments_disabled": True})
            self.assertEqual(proof.headers["strict-transport-security"], "max-age=31536000")
            self.assertEqual(proof.headers["cache-control"], "no-store")

    def test_password_change_rate_and_body_limits(self):
        self.register()
        route = "/api/v1/auth/password"
        with patch("app.auth.bcrypt.checkpw") as check:
            rejected = self.client.post(route, content=b"x" * 32769, headers=self.origin)
            self.assertEqual(rejected.status_code, 413)
            for _ in range(4):
                self.assertEqual(self.client.post(route, json={}, headers=self.origin).status_code, 422)
            self.assertEqual(self.client.post(route, json={}, headers=self.origin).status_code, 429)
            check.assert_not_called()

    def test_unversioned_expired_wrong_audience_and_tampered_tokens_fail(self):
        user = self.register()
        now = utc_now()
        claims = {"sub": user["id"], "ver": 0, "iat": now, "exp": now + timedelta(hours=1),
                  "aud": "devguard-api", "iss": "devguard"}
        legacy = {key: value for key, value in claims.items() if key != "ver"}
        cases = [
            jwt.encode(legacy, JWT_SECRET, algorithm="HS256"),
            jwt.encode({**claims, "exp": now - timedelta(seconds=1)}, JWT_SECRET, algorithm="HS256"),
            jwt.encode({**claims, "aud": "another-service"}, JWT_SECRET, algorithm="HS256"),
            jwt.encode({**claims, "ver": True}, JWT_SECRET, algorithm="HS256"),
            jwt.encode(claims, "wrong-key-for-negative-security-test-12345", algorithm="HS256"),
        ]
        for token in cases:
            with self.subTest(token_kind=cases.index(token)):
                self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code, 401)

    def test_shield_login_scope_and_cors(self):
        self.register()
        origin = "https://ubix-shield-web.onrender.com"
        preflight = {"Origin": origin, "Access-Control-Request-Method": "POST",
                     "Access-Control-Request-Headers": "authorization,content-type"}
        self.assertEqual(self.client.options("/api/v1/auth/shield/login", headers=preflight).headers["access-control-allow-origin"], origin)
        self.assertNotIn("access-control-allow-origin", self.client.options("/api/v1/auth/shield/login", headers={**preflight, "Origin": "https://foreign.example"}).headers)
        self.client.cookies.clear()
        self.assertEqual(self.client.post("/api/v1/auth/shield/login", headers={"Origin": "https://foreign.example"}, json=self.credentials).status_code, 403)
        result = self.client.post("/api/v1/auth/shield/login", headers={"Origin": origin}, json=self.credentials)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["expires_in"], 900)
        self.assertNotIn("set-cookie", result.headers)
        token = result.json()["access_token"]
        headers = {"Authorization": "Bearer " + token, "Origin": origin}
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=headers).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/assessments", headers=headers).status_code, 403)
        self.assertEqual(self.client.post("/api/v1/assessments/website", headers=headers, json={"url": "https://example.com", "authorized": True}).status_code, 403)
        initial = self.client.post("/api/v1/assessments/phishing", headers=headers, json={"url": "https://example.com"})
        self.assertEqual(initial.status_code, 202, initial.text)
        self.assertEqual(self.client.get("/api/v1/assessments/" + initial.json()["id"], headers=headers).status_code, 200)

    def test_cross_origin_logout_does_not_revoke_session(self):
        self.register()
        for origin in (None, "null", "https://foreign.example"):
            headers = {"Origin": origin} if origin else {}
            self.assertEqual(self.client.post("/api/v1/auth/session/logout", headers=headers).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)

    def test_production_session_cookie_flags(self):
        with patch("app.auth.SECURE_TRANSPORT", True):
            response = self.client.post("/api/v1/auth/register", headers=self.origin,
                                        json={"name": "Cookie Reviewer", **self.credentials})
        self.assertEqual(response.status_code, 201, response.text)
        cookie = response.headers["set-cookie"]
        for flag in ("HttpOnly", "Secure", "SameSite=lax", "Path=/api"):
            self.assertIn(flag, cookie)
        self.assertNotIn("password", response.text)
        self.assertNotIn("auth_version", response.json())

    def test_login_rate_limit_cannot_be_bypassed_by_forwarded_header(self):
        for attempt in range(20):
            response = self.client.post("/api/v1/auth/login", json={},
                                        headers={"X-Forwarded-For": f"198.51.100.{attempt}"})
            self.assertEqual(response.status_code, 422)
        rejected = self.client.post("/api/v1/auth/login", json={}, headers={"X-Forwarded-For": "203.0.113.1"})
        self.assertEqual(rejected.status_code, 429)
        self.assertEqual(rejected.headers["Retry-After"], "60")
        self.assertEqual(rejected.headers["Cache-Control"], "no-store")
        self.assertEqual(rejected.headers["X-Content-Type-Options"], "nosniff")

    def test_validation_errors_do_not_echo_rejected_credentials(self):
        marker = "synthetic-sensitive-input-only-for-regression-test"
        routes = (
            ("/api/v1/auth/register", self.origin),
            ("/api/v1/auth/login", self.origin),
            ("/api/v1/auth/session/login", self.origin),
            ("/api/v1/auth/shield/login", {"Origin": "https://ubix-shield-web.onrender.com"}),
        )
        for path, headers in routes:
            with self.subTest(path=path):
                response = self.client.post(path, headers=headers, json={
                    "name": "Validation Reviewer",
                    "email": {"value": marker},
                    "password": [marker],
                })
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.json(), {"detail": "Invalid request data."})
                self.assertNotIn(marker, response.text)
                self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_phishing_history_and_pending_options_minimize_private_urls(self):
        self.register()
        marker = "synthetic-private-url-value"
        origin = "https://example.org"
        raw = f"{origin}/reset/{marker}?token={marker}"
        cases = (
            (raw, False, origin),
            (raw, True, raw),
            (f"https://user:{marker}@example.org/reset/{marker}?token={marker}", True, origin),
        )
        for url, consent, queued_url in cases:
            with self.subTest(consent=consent, embedded_credentials="@" in url):
                response = self.client.post("/api/v1/assessments/phishing", headers=self.origin,
                                            json={"url": url, "reputation": consent})
                self.assertEqual(response.status_code, 202, response.text)
                self.assertEqual(response.json()["source_reference"], origin)
                self.assertNotIn(marker, response.text)
                with Session.begin() as db:
                    row = db.get(Assessment, response.json()["id"])
                    self.assertEqual(row.source_reference, origin)
                    self.assertEqual(row.options["analysis_url"], queued_url)
                    db.delete(row)  # Remove only this isolated pending test fixture.

    def test_oversized_json_rejected_before_password_work(self):
        with patch("app.auth.authenticate") as authenticate:
            response = self.client.post("/api/v1/auth/login", content=b"x" * 32769,
                                        headers={"Content-Type": "application/json"})
        self.assertEqual(response.status_code, 413)
        authenticate.assert_not_called()
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    def test_health_requires_both_database_tables_and_auth_migration(self):
        self.assertEqual(self.client.get("/api/v1/health").status_code, 200)
        with patch("app.main.Session") as sessions:
            sessions.return_value.__enter__.return_value.execute.side_effect = [None, RuntimeError("missing auth column")]
            response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"status": "database_unavailable"})
        self.assertNotIn("auth column", response.text)


class WorkerSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def job(self, **overrides):
        with Session.begin() as db:
            user = User(name="Queue Reviewer", email=f"queue-{uuid4().hex}@example.org", password_hash="unused-test-hash")
            db.add(user)
            db.flush()
            data = {"user_id": user.id, "source_type": "zip", "project_name": "Security test",
                    "source_reference": "test.zip", "archive": b"private-source-code",
                    "options": {"analysis_url": "https://example.org/?token=private"}}
            data.update(overrides)
            job = Assessment(**data)
            db.add(job)
            db.flush()
            return job.id

    def test_failed_job_removes_uploaded_source_and_sensitive_options(self):
        job_id = self.job()
        with patch("app.queue.run_job", side_effect=ScanError("Test archive rejected")):
            self.assertTrue(process_one())
        with Session() as db:
            result = db.get(Assessment, job_id)
            self.assertEqual(result.status, "failed")
            self.assertIsNone(result.archive)
            self.assertEqual(result.options, {})
            self.assertIsNone(result.claim)

    def test_expired_claim_is_retired_and_payload_purged(self):
        job_id = self.job(status="processing", claim=str(uuid4()), updated_at=utc_now() - timedelta(minutes=6))
        process_one()
        with Session() as db:
            result = db.get(Assessment, job_id)
            self.assertEqual(result.status, "failed")
            self.assertIsNotNone(result.completed_at)
            self.assertIsNone(result.archive)
            self.assertEqual(result.options, {})
            self.assertIsNone(result.claim)


class ProductionConfigurationTests(unittest.TestCase):
    def config_process(self, **overrides):
        environment = {**os.environ, "DEVGUARD_ENV": "production", "DATABASE_URL": "postgresql+psycopg://test:unused@localhost/test",
                       "PUBLIC_ORIGIN": "https://devguard.example.org", "JWT_SECRET": "test-only-configuration-secret-long-enough"}
        environment.update(overrides)
        return subprocess.run([sys.executable, "-c", "import app.config"], env=environment, capture_output=True, text=True, timeout=5)

    def test_production_rejects_insecure_defaults_and_environment_typos(self):
        self.assertEqual(self.config_process().returncode, 0)
        for values in ({"JWT_SECRET": ""}, {"PUBLIC_ORIGIN": "http://devguard.example.org"},
                       {"DATABASE_URL": "sqlite:///./test.db"}, {"DEVGUARD_ENV": "prodution"}):
            with self.subTest(values=values):
                self.assertNotEqual(self.config_process(**values).returncode, 0)


    def test_payment_environment_boundaries(self):
        disabled = dict(BILLING_PROVIDER="unconfigured", SAFEPAY_ENV="production",
                        SAFEPAY_LIVE_ENABLED="false", STRIPE_LIVE_ENABLED="false")
        self.assertEqual(self.config_process(**disabled).returncode, 0)
        for values in (
            {"SAFEPAY_LIVE_ENABLED": "yes"},
            {"SAFEPAY_LIVE_ENABLED": "true"},
            {"STRIPE_LIVE_ENABLED": "true"},
            {"BILLING_PROVIDER": "safepay", "SAFEPAY_ENV": "sandbox"},
            {"DEVGUARD_ENV": "development", "BILLING_PROVIDER": "safepay", "SAFEPAY_ENV": "production"},
            {"DEVGUARD_ENV": "test", "BILLING_PROVIDER": "safepay", "SAFEPAY_LIVE_ENABLED": "true"},
            {"BILLING_PROVIDER": "stripe", "STRIPE_SECRET_KEY": "sk_live_fixture"},
            {"BILLING_PROVIDER": "stripe", "STRIPE_SECRET_KEY": "sk_test_fixture", "STRIPE_LIVE_ENABLED": "true"},
            {"DEVGUARD_ENV": "test", "BILLING_PROVIDER": "stripe", "STRIPE_SECRET_KEY": "sk_live_fixture"},
        ):
            with self.subTest(values=values):
                self.assertNotEqual(self.config_process(**{**disabled, **values}).returncode, 0)

    def test_staging_rejects_production_origins_databases_and_payment_credentials(self):
        base = {"DEVGUARD_ENV": "staging", "DATABASE_URL": "postgresql+psycopg://test:unused@localhost/devguard_staging",
                "PUBLIC_ORIGIN": "https://devguard-staging.example.org", "BILLING_PROVIDER": "unconfigured",
                "STRIPE_SECRET_KEY": "", "STRIPE_WEBHOOK_SECRET": "", "STRIPE_PRICE_MONTHLY": "", "STRIPE_PRICE_YEARLY": "",
                "SAFEPAY_ENV": "", "SAFEPAY_SECRET_KEY": "", "SAFEPAY_WEBHOOK_SECRET": "", "SAFEPAY_LIVE_ENABLED": "false",
                "SAFEPAY_PLAN_MONTHLY": "", "SAFEPAY_PLAN_YEARLY": "", "WEB_RISK_API_KEY": ""}
        self.assertEqual(self.config_process(**base).returncode, 0)
        for values in (
            {"JWT_SECRET": ""}, {"DATABASE_URL": "postgresql+psycopg://test:unused@localhost/devguard"},
            {"PUBLIC_ORIGIN": "https://devguard-ai-backend-ylat.onrender.com"},
            {"PUBLIC_ORIGIN": "http://devguard-staging.example.org"}, {"BILLING_PROVIDER": "safepay"},
            {"SAFEPAY_LIVE_ENABLED": "true"}, {"STRIPE_SECRET_KEY": "test-fixture"}, {"WEB_RISK_API_KEY": "test-fixture"},
        ):
            with self.subTest(values=values):
                self.assertNotEqual(self.config_process(**{**base, **values}).returncode, 0)


if __name__ == "__main__":
    unittest.main()
