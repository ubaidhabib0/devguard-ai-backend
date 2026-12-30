"""Certificate-checked HTTPS provider fixture. No external email or real API key."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_identity
from app import lifecycle

FIXTURE_KEY = "re_synthetic_key_only_for_ci"
FROM = "fixture-sender@example.org"


class MailHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 8192:
            self.send_error(413)
            return
        data = json.loads(self.rfile.read(size))
        self.server.messages.append((self.path, self.headers.get("Authorization"), data))
        self.send_response(self.server.status)
        if self.server.status == 307:
            self.send_header("Location", "/must-not-follow")
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.server.reply)


class IdentityResendTests(unittest.TestCase):
    setUpClass = classmethod(test_identity.IdentityTests.setUpClass.__func__)
    setUp = test_identity.IdentityTests.setUp
    register = test_identity.IdentityTests.register
    post = test_identity.IdentityTests.post
    status = test_identity.IdentityTests.status

    def test_https_provider_full_identity_flows_and_failure_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="devguard-https-mail-") as temp:
            cert, key = Path(temp)/"cert.pem", Path(temp)/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                            "-keyout",str(key),"-out",str(cert)], check=True, capture_output=True, timeout=30)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.minimum_version = ssl.TLSVersion.TLSv1_2
            server_context.load_cert_chain(cert, key)
            client_context = ssl.create_default_context(cafile=str(cert))
            client_context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.assertTrue(client_context.check_hostname)
            self.assertEqual(client_context.verify_mode, ssl.CERT_REQUIRED)
            with ThreadingHTTPServer(("127.0.0.1", 0), MailHandler) as server:
                server.socket = server_context.wrap_socket(server.socket, server_side=True)
                server.messages = []
                server.status = 200
                server.reply = json.dumps({"id": str(uuid4())}).encode()
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                port = server.server_address[1]
                # Override the fixed endpoint only inside this isolated TLS test.
                with patch.multiple(lifecycle, RESEND_EMAIL_ENDPOINT=f"https://localhost:{port}/emails",
                                    IDENTITY_MAIL_PROVIDER="resend", IDENTITY_RESEND_API_KEY=FIXTURE_KEY,
                                    RECOVERY_MAIL_FROM=FROM, RECOVERY_ENABLED=True,
                                    STAGING=True, IDENTITY_STAGING_RECIPIENT=self.credentials["email"]), \
                     patch.object(lifecycle.ssl, "create_default_context", return_value=client_context):
                    try:
                        self.assertEqual(self.post("email/start").status_code, 202)
                        self.assertEqual(len(server.messages), 1)
                        path, authorization, message = server.messages[0]
                        self.assertEqual(path, "/emails")
                        self.assertEqual(authorization, "Bearer "+FIXTURE_KEY)
                        self.assertEqual(set(message), {"from", "to", "subject", "text"})
                        self.assertEqual(message["from"], FROM)
                        self.assertEqual(message["to"], [self.credentials["email"]])
                        self.assertEqual(message["subject"], "DevGuard AI email verification")
                        code = message["text"].splitlines()[1]
                        self.assertEqual(self.post("email/finish", {"code":code}).status_code, 204)
                        self.assertEqual(self.post("email/finish", {"code":code}).status_code, 400)
                        self.assertTrue(self.status().json()["email_verified"])
                        self.assertEqual(self.post("password/recovery/start", {"email":self.credentials["email"]}, {}).status_code,202)
                        self.assertEqual(len(server.messages),2)
                        message = server.messages[1][2]
                        self.assertEqual(message["subject"],"DevGuard AI password recovery")
                        code = message["text"].splitlines()[3]
                        reset = {"email":self.credentials["email"],"code":code,"new_password":"fixture-new-password-123A7!"}
                        self.assertEqual(self.post("password/recovery/finish",reset,{}).status_code,204)
                        self.assertEqual(self.post("password/recovery/finish",reset,{}).status_code,400)
                        self.assertEqual(self.status().status_code,401)
                        self.assertEqual(self.client.post("/api/v1/auth/login",json={
                            "email":self.credentials["email"],"password":reset["new_password"]}).status_code,200)
                        # Staging recipient restriction prevents any provider call.
                        lifecycle.send_identity_email("other@example.org","fixture","private")
                        self.assertEqual(len(server.messages),2)
                        # Verified TLS rejects the wrong hostname; no HTTP request arrives.
                        with patch.object(lifecycle,"RESEND_EMAIL_ENDPOINT",f"https://127.0.0.1:{port}/emails"):
                            with self.assertLogs("app.lifecycle",level="WARNING") as warnings:
                                lifecycle.send_identity_email(self.credentials["email"],"fixture","private")
                        self.assertNotIn(FIXTURE_KEY, " ".join(warnings.output))
                        self.assertEqual(len(server.messages),2)
                        # A 307 must not retransmit credentials/codes to the redirect.
                        server.status = 307
                        with self.assertLogs("app.lifecycle", level="WARNING") as warnings:
                            lifecycle.send_identity_email(self.credentials["email"],"fixture","private")
                        self.assertEqual(len(server.messages),3)
                        self.assertNotIn("private", " ".join(warnings.output))
                        for status, reply in [(401,b'{"error":"sensitive-provider-error"}'),
                                              (200,b'{"id":"not-a-uuid"}'), (200,b"x"*9000)]:
                            server.status,server.reply=status,reply
                            with self.assertLogs("app.lifecycle",level="WARNING") as warnings:
                                lifecycle.send_identity_email(self.credentials["email"],"fixture","private")
                            output=" ".join(warnings.output)
                            for value in (FIXTURE_KEY, self.credentials["email"], "private", "sensitive-provider-error"):
                                self.assertNotIn(value,output)
                        self.assertEqual(len(server.messages),6)
                    finally:
                        server.shutdown()
                        thread.join(timeout=5)


class IdentityMailConfigurationTests(unittest.TestCase):
    def startup(self, **changes):
        env = {k:v for k,v in os.environ.items() if not k.startswith(("DEVGUARD_", "IDENTITY_", "RECOVERY_", "STRIPE_", "SAFEPAY_"))}
        env.update(DEVGUARD_ENV="staging", DATABASE_URL="postgresql+psycopg://fixture:fixture@localhost/devguard_staging_ci",
                   PUBLIC_ORIGIN="https://staging.example.org", JWT_SECRET=secrets.token_urlsafe(40),
                   BILLING_PROVIDER="unconfigured", WEB_RISK_API_KEY="", DEVGUARD_RECOVERY_ENABLED="true",
                   DEVGUARD_IDENTITY_MAIL_PROVIDER="resend", IDENTITY_RESEND_API_KEY=FIXTURE_KEY,
                   RECOVERY_MAIL_FROM=FROM, IDENTITY_STAGING_RECIPIENT="controlled@example.org")
        env.update(changes)
        return subprocess.run([sys.executable,"-c","import app.config"],env=env,capture_output=True,timeout=15)

    def test_configuration_fail_closed_and_no_secret_disclosure(self):
        self.assertEqual(self.startup().returncode,0)
        for changes in (
            {"IDENTITY_RESEND_API_KEY":""},
            {"IDENTITY_RESEND_API_KEY":"re_fixture\r\nunsafe"},
            {"IDENTITY_STAGING_RECIPIENT":""},
            {"IDENTITY_STAGING_RECIPIENT":"one@example.org,two@example.org"},
            {"RECOVERY_MAIL_FROM":"sender@example.org\r\nBcc:other@example.org"},
            {"DEVGUARD_IDENTITY_MAIL_PROVIDER":"arbitrary"},
        ):
            with self.subTest(changes=list(changes)):
                result=self.startup(**changes)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(FIXTURE_KEY.encode(),result.stderr)

    def test_disabled_features_require_no_service_credential(self):
        result=self.startup(DEVGUARD_RECOVERY_ENABLED="false", IDENTITY_RESEND_API_KEY="",
                            IDENTITY_STAGING_RECIPIENT="",RECOVERY_MAIL_FROM="")
        self.assertEqual(result.returncode,0)
