"""Identity security regressions use synthetic accounts, keys, and mail delivery."""
from datetime import timedelta
from hashlib import sha256
import os
import secrets
import unittest
from unittest.mock import patch
from uuid import uuid4

import pyotp
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from test_app import app, engine
from app import identity
from app.auth import COOKIE
from app.db import AccountMfa, Base, EmailVerification, Session, User, utc_now
from app.main import requests_by_route


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def setUp(self):
        requests_by_route.clear()
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.key = Fernet.generate_key().decode()
        patcher = patch.multiple(identity, EMAIL_VERIFICATION_ENABLED=True,
                                 MFA_ENROLLMENT_ENABLED=True, MFA_KEY=self.key)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.password = "synthetic-password-only-123A7!"
        self.credentials = {"email": f"identity-{uuid4().hex}@example.org", "password":self.password}
        self.user_id, self.headers = self.register(self.credentials)

    def register(self, credentials):
        response = self.client.post("/api/v1/auth/register", json={"name":"Identity fixture", **credentials})
        self.assertEqual(response.status_code, 201)
        user_id = response.json()["id"]
        self.assertFalse(response.json()["email_verified"])
        token = self.client.post("/api/v1/auth/login", json=credentials).json()["access_token"]
        return user_id, {"Authorization":"Bearer "+token}

    def post(self, path, data=None, headers=None):
        return self.client.post("/api/v1/auth/"+path, json=data or {}, headers=self.headers if headers is None else headers)

    def status(self, headers=None):
        return self.client.get("/api/v1/auth/identity", headers=self.headers if headers is None else headers)

    def otp(self, secret, step=None):
        return pyotp.TOTP(secret).now() if step is None else pyotp.TOTP(secret).at(step*30)

    def setup_mfa(self):
        response = self.post("mfa/start", {"current_password":self.password})
        self.assertEqual(response.status_code, 200, response.text)
        setup = response.json()
        with Session() as db:
            record = db.get(AccountMfa,self.user_id)
            self.assertNotIn(setup["secret"], record.encrypted_secret)
            self.assertFalse(record.enabled)
        return setup["secret"]

    def confirm(self, secret):
        response = self.post("mfa/confirm", {"current_password":self.password,"code":self.otp(secret)})
        self.assertEqual(response.status_code,200,response.text)
        codes = response.json()["backup_codes"]
        self.assertEqual(len(set(codes)), 8)
        self.assertEqual(self.status().status_code,401)
        return codes

    @patch("app.identity.send_identity_email")
    def test_email_verified_only_with_valid_bound_code(self, mail):
        self.assertFalse(self.status().json()["email_verified"])
        response = self.post("email/start")
        self.assertEqual(response.status_code,202)
        self.assertEqual(response.json(),{"status":"accepted"})
        self.assertEqual(mail.call_count,1)
        recipient, subject, body = mail.call_args.args
        self.assertEqual(recipient,self.credentials["email"])
        code = body.splitlines()[1]
        self.assertEqual(len(code),43)
        self.assertNotIn(code,response.text)
        with Session() as db:
            self.assertEqual(db.get(EmailVerification,self.user_id).token_sha256,sha256(code.encode()).hexdigest())
        self.assertEqual(self.post("email/start").status_code,202)
        self.assertEqual(mail.call_count,1)
        other_id, other_headers = self.register({"email":f"other-{uuid4().hex}@example.org","password":self.password})
        self.assertNotEqual(other_id,self.user_id)
        self.assertEqual(self.post("email/finish",{"code":code},other_headers).status_code,400)
        self.assertEqual(self.post("email/finish",{"code":secrets.token_urlsafe(32)}).status_code,400)
        self.assertEqual(self.post("email/finish",{"code":code}, {**self.headers,"Origin":"https://foreign.example"}).status_code,403)
        self.assertEqual(self.post("email/finish",{"code":code}).status_code,204)
        self.assertTrue(self.status().json()["email_verified"])
        self.assertFalse(self.status(other_headers).json()["email_verified"])
        self.assertEqual(self.post("email/finish",{"code":code}).status_code,400)
        self.assertEqual(self.post("email/start").status_code,202)
        self.assertEqual(mail.call_count,1)

    @patch("app.identity.send_identity_email")
    def test_verification_expiry_and_session_binding(self, mail):
        self.assertEqual(self.post("email/start").status_code,202)
        code = mail.call_args.args[2].splitlines()[1]
        with Session.begin() as db:
            row = db.get(EmailVerification,self.user_id)
            row.requested_at = utc_now()-timedelta(minutes=20)
            row.expires_at = utc_now()-timedelta(minutes=5)
        self.assertEqual(self.post("email/finish",{"code":code}).status_code,400)
        self.assertEqual(self.post("email/start").status_code,202)
        code = mail.call_args.args[2].splitlines()[1]
        self.assertEqual(self.post("native/logout-all").status_code,204)
        token = self.post("login",self.credentials,{}).json()["access_token"]
        self.assertEqual(self.post("email/finish",{"code":code},{"Authorization":"Bearer "+token}).status_code,400)

    def test_mfa_replay_backup_codes_all_login_routes_and_disable(self):
        secret = self.setup_mfa()
        codes = self.confirm(secret)
        with Session() as db:
            row = db.get(AccountMfa,self.user_id)
            self.assertTrue(row.enabled)
            self.assertEqual(row.backup_digests,[sha256(c.encode()).hexdigest() for c in codes])
            used_step = row.last_step
        for path, headers in [("login",{}),("session/login",{"Origin":"http://testserver"}),("shield/login",{})]:
            response = self.post(path,self.credentials,headers)
            self.assertEqual(response.status_code,428)
            self.assertNotIn("access_token", response.json())
            self.assertNotIn(COOKIE,response.cookies)
        # Confirmation consumed the current step; replay cannot sign in.
        self.assertEqual(self.post("login",{**self.credentials,"mfa_code":self.otp(secret,used_step)},{}).status_code,401)
        response = self.post("login",{**self.credentials,"mfa_code":codes[0]}, {})
        self.assertEqual(response.status_code,200)
        token = response.json()["access_token"]
        headers = {"Authorization":"Bearer "+token}
        status = self.status(headers).json()
        self.assertTrue(status["mfa_enabled"])
        self.assertEqual(status["backup_codes_remaining"],7)
        self.assertEqual(self.post("login",{**self.credentials,"mfa_code":codes[0]},{}).status_code,401)
        response = self.post("session/login",{**self.credentials,"mfa_code":codes[1]},{"Origin":"http://testserver"})
        self.assertEqual(response.status_code,200)
        self.assertIn(COOKIE,response.cookies)
        self.client.cookies.clear()
        response = self.post("shield/login",{**self.credentials,"mfa_code":codes[2]}, {})
        self.assertEqual(response.status_code,200)
        shield = {"Authorization":"Bearer "+response.json()["access_token"]}
        self.assertEqual(self.status(shield).status_code,403)
        self.assertEqual(self.post("mfa/disable",{"current_password":"wrong","code":codes[3]},headers).status_code,403)
        self.assertEqual(self.post("mfa/disable",{"current_password":self.password,"code":codes[3]},headers).status_code,204)
        self.assertEqual(self.status(headers).status_code,401)
        self.assertEqual(self.post("login",self.credentials,{}).status_code,200)

    def test_enrollment_expiry_and_rate_limit_persist(self):
        secret = self.setup_mfa()
        with Session.begin() as db:
            db.get(AccountMfa,self.user_id).enrollment_expires_at=utc_now()-timedelta(seconds=1)
        self.assertEqual(self.post("mfa/confirm",{"current_password":self.password,"code":self.otp(secret)}).status_code,409)
        secret = self.setup_mfa()
        codes = self.confirm(secret)
        for _ in range(5):
            self.assertEqual(self.post("login",{**self.credentials,"mfa_code":"invalid"},{}).status_code,401)
        self.assertEqual(self.post("login",{**self.credentials,"mfa_code":codes[0]},{}).status_code,429)
        with Session.begin() as db:
            row = db.get(AccountMfa,self.user_id)
            self.assertEqual(row.failed_attempts,5)
            row.locked_until=utc_now()-timedelta(seconds=1)
        self.assertEqual(self.post("login",{**self.credentials,"mfa_code":codes[0]},{}).status_code,200)

    def test_missing_key_and_disabled_enrollment_fail_closed(self):
        secret = self.setup_mfa()
        codes = self.confirm(secret)
        with patch.object(identity,"MFA_ENROLLMENT_ENABLED",False):
            self.assertEqual(self.post("login",self.credentials,{}).status_code,428)
            with patch.object(identity,"MFA_KEY",""):
                self.assertEqual(self.post("login",{**self.credentials,"mfa_code":codes[0]},{}).status_code,503)
            response = self.post("login",{**self.credentials,"mfa_code":codes[0]}, {})
            self.assertEqual(response.status_code,200)
            headers = {"Authorization":"Bearer "+response.json()["access_token"]}
            self.assertEqual(self.post("mfa/start",{"current_password":self.password},headers).status_code,503)
            self.assertTrue(self.status(headers).json()["mfa_enabled"])
        with patch.object(identity,"EMAIL_VERIFICATION_ENABLED",False):
            self.assertEqual(self.post("email/start",headers=headers).status_code,503)

    def test_password_recovery_cannot_disable_mfa(self):
        secret = self.setup_mfa()
        codes = self.confirm(secret)
        from app import lifecycle
        with patch.object(lifecycle,"RECOVERY_ENABLED",True), patch.object(lifecycle,"send_recovery_email") as mail:
            self.assertEqual(self.post("password/recovery/start",{"email":self.credentials["email"]},{}).status_code,202)
            code = mail.call_args.args[1]
            new_password = "synthetic-replacement-passwordA7!"
            self.assertEqual(self.post("password/recovery/finish",{"email":self.credentials["email"],
                "code":code,"new_password":new_password},{}).status_code,204)
        self.credentials["password"]=new_password
        self.assertEqual(self.post("login",self.credentials,{}).status_code,428)
        self.assertEqual(self.post("login",{**self.credentials,"mfa_code":codes[0]},{}).status_code,200)
