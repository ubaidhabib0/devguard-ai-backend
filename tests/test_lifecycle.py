"""Account lifecycle tests use isolated accounts and a fake mail delivery boundary."""
from datetime import timedelta
from hashlib import sha256
import os
import secrets
import ssl
import unittest
from unittest.mock import patch
from uuid import uuid4

from test_app import app, engine
from fastapi.testclient import TestClient
from app.db import AccountClosureRequest, Base, BillingSubscription, PasswordRecovery, Session, User, utc_now
from app.main import requests_by_route
from app import lifecycle


class LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def setUp(self):
        requests_by_route.clear()
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.start = "/api/v1/auth/password/recovery/start"
        self.finish = "/api/v1/auth/password/recovery/finish"
        self.closure = "/api/v1/auth/closure-request"
        self.admin = "/api/v1/auth/admin/closure-requests"
        self.credentials = {"email": f"lifecycle-{uuid4().hex}@example.org", "password":"initial-fixture-password-123A7!"}

    def register(self, data=None, *, admin=False):
        data = data or self.credentials
        response = self.client.post("/api/v1/auth/register", json={"name":"Lifecycle fixture", **data})
        self.assertEqual(response.status_code, 201, response.text)
        user_id = response.json()["id"]
        if admin:
            with Session.begin() as db:
                db.get(User, user_id).role = "admin"
        token = self.client.post("/api/v1/auth/login", json=data).json()["access_token"]
        return user_id, {"Authorization": "Bearer " + token}

    @patch("app.lifecycle.RECOVERY_ENABLED", True)
    @patch("app.lifecycle.send_recovery_email")
    def test_recovery_is_generic_single_use_and_revokes_existing_sessions(self, send):
        user_id, headers = self.register()
        email = self.credentials["email"]
        unknown = self.client.post(self.start, json={"email": f"unknown-{uuid4().hex}@example.org"})
        known = self.client.post(self.start, json={"email":email})
        self.assertEqual((known.status_code, known.json()), (unknown.status_code, unknown.json()))
        self.assertEqual(known.status_code, 202)
        self.assertEqual(send.call_count, 1)
        recipient, code = send.call_args.args
        self.assertEqual(recipient, email)
        self.assertEqual(len(code), 43)
        self.assertNotIn(code, known.text)
        with Session() as db:
            row = db.get(PasswordRecovery, user_id)
            self.assertEqual(row.token_sha256, sha256(code.encode()).hexdigest())
            self.assertNotEqual(row.token_sha256, code)
        again = self.client.post(self.start, json={"email":email})
        self.assertEqual(again.json(), known.json())
        self.assertEqual(send.call_count, 1)
        data = {"email":email, "code":code, "new_password":"replacement-fixture-passwordA7!"}
        self.assertEqual(self.client.post(self.finish, json={**data,"code":secrets.token_urlsafe(32)}).status_code, 400)
        self.assertEqual(self.client.post(self.finish, json=data, headers={"Origin":"https://foreign.example"}).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=headers).status_code, 200)
        self.assertEqual(self.client.post(self.finish, json=data).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=headers).status_code, 401)
        self.assertEqual(self.client.post(self.finish, json=data).status_code, 400)
        self.assertEqual(self.client.post("/api/v1/auth/login", json=self.credentials).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/login", json={"email":email,"password":data["new_password"]}).status_code, 200)
        with Session() as db:
            self.assertIsNone(db.get(PasswordRecovery, user_id))

    @patch("app.lifecycle.RECOVERY_ENABLED", True)
    @patch("app.lifecycle.send_recovery_email")
    def test_expiry_and_version_change_invalidate_recovery(self, send):
        user_id, headers = self.register()
        email = self.credentials["email"]
        self.assertEqual(self.client.post(self.start, json={"email":email}).status_code, 202)
        code = send.call_args.args[1]
        with Session.begin() as db:
            row = db.get(PasswordRecovery, user_id)
            row.requested_at = utc_now() - timedelta(minutes=20)
            row.expires_at = utc_now() - timedelta(minutes=5)
        data = {"email":email,"code":code,"new_password":"new-fixture-password-456A7!"}
        self.assertEqual(self.client.post(self.finish, json=data).status_code, 400)
        self.assertEqual(self.client.post(self.start, json={"email":email}).status_code, 202)
        newer = send.call_args.args[1]
        self.assertNotEqual(newer, code)
        self.assertEqual(self.client.post("/api/v1/auth/native/logout-all", headers=headers).status_code, 204)
        self.assertEqual(self.client.post(self.finish, json={**data,"code":newer}).status_code, 400)

    @patch("app.lifecycle.RECOVERY_ENABLED", False)
    @patch("app.lifecycle.CLOSURE_REQUESTS_ENABLED", False)
    def test_features_disabled_without_operator_configuration(self):
        _, headers = self.register()
        self.assertEqual(self.client.post(self.start, json={"email":self.credentials["email"]}).status_code, 503)
        self.assertEqual(self.client.get(self.closure, headers=headers).status_code, 503)

    @patch("app.lifecycle.CLOSURE_REQUESTS_ENABLED", True)
    def test_durable_closure_request_and_review_preserve_billing_and_ownership(self):
        owner, headers = self.register()
        other, other_headers = self.register({"email":f"other-{uuid4().hex}@example.org","password":"other-fixture-passwordA7!"})
        _, admin_headers = self.register({"email":f"admin-{uuid4().hex}@example.org","password":"admin-fixture-passwordA7!"}, admin=True)
        with Session.begin() as db:
            row = BillingSubscription(user_id=owner, provider="safepay", environment="sandbox", plan_id="plan_fixture",
                                      term="monthly", unit_amount=599, currency="USD", status="active")
            db.add(row)
            db.flush()
            billing_id = row.id
        self.assertEqual(self.client.get(self.closure, headers=headers).json(), {"status":"none"})
        data = {"current_password":self.credentials["password"],"confirmation":"REQUEST"}
        self.assertEqual(self.client.post(self.closure, json={**data,"current_password":"wrong"}, headers=headers).status_code, 403)
        self.assertEqual(self.client.post(self.closure, json=data, headers=headers).json()["status"], "pending")
        self.assertEqual(self.client.get(self.closure, headers=other_headers).json(), {"status":"none"})
        self.assertEqual(self.client.get(self.admin, headers=headers).status_code, 403)
        self.assertEqual(self.client.post(self.closure, json={**data,"confirmation":"WITHDRAW"}, headers=headers).json()["status"],"withdrawn")
        self.assertEqual(self.client.post(self.closure, json=data, headers=headers).json()["status"],"pending")
        listing = self.client.get(self.admin, headers=admin_headers).json()["items"]
        self.assertTrue(any(row["user_id"] == owner for row in listing))
        self.assertFalse(any(row["user_id"] == other for row in listing))
        payload = {"current_password":"admin-fixture-passwordA7!","action":"review"}
        self.assertEqual(self.client.post(self.admin+"/"+owner, json=payload, headers=headers).status_code, 403)
        self.assertEqual(self.client.post(self.admin+"/"+owner, json=payload, headers=admin_headers).json()["status"],"in_review")
        self.assertEqual(self.client.post(self.closure, json={**data,"confirmation":"WITHDRAW"}, headers=headers).status_code,409)
        self.assertEqual(self.client.post(self.admin+"/"+owner, json={**payload,"action":"resolve"}, headers=admin_headers).json()["status"],"resolved")
        with Session() as db:
            self.assertEqual(db.get(AccountClosureRequest, owner).status, "resolved")
            self.assertIsNotNone(db.get(User, owner))
            self.assertEqual(db.get(BillingSubscription, billing_id).status, "active")

    @patch("app.lifecycle.RECOVERY_MAIL_FROM", "security@example.org")
    @patch("app.lifecycle.RECOVERY_SMTP_HOST", "smtp.example.org")
    @patch("app.lifecycle.RECOVERY_SMTP_USERNAME", "fixture-sender")
    @patch("app.lifecycle.RECOVERY_SMTP_PASSWORD", "fixture-only-secret")
    @patch("app.lifecycle.smtplib.SMTP_SSL")
    def test_recovery_mail_uses_tls_verification_and_contains_code_only_in_message(self, smtp):
        token = secrets.token_urlsafe(32)
        lifecycle.send_recovery_email("recipient@example.org", token)
        self.assertEqual(smtp.call_args.args, ("smtp.example.org",465))
        context = smtp.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        session = smtp.return_value.__enter__.return_value
        session.login.assert_called_once_with("fixture-sender","fixture-only-secret")
        message = session.send_message.call_args.args[0]
        self.assertEqual(message["To"], "recipient@example.org")
        self.assertIn(token, message.get_content())
        self.assertNotIn("fixture-only-secret", message.as_string())


if __name__ == "__main__":
    unittest.main()
