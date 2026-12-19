import io
import ipaddress
import os
import stat
import tempfile
import threading
import time
import unittest
import zipfile
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

_TEST_DIRECTORY = tempfile.TemporaryDirectory(prefix="devguard-tests-")
# The test database is always isolated. A dedicated PostgreSQL database can be supplied by CI.
os.environ["DATABASE_URL"] = os.environ.get("DEVGUARD_TEST_DATABASE_URL", f"sqlite:///{Path(_TEST_DIRECTORY.name) / 'test.db'}")
os.environ["PUBLIC_ORIGIN"] = "http://testserver"
os.environ["DEVGUARD_ENV"] = "test"

from fastapi.testclient import TestClient

from app.archive import MAX_RATIO, ScanError, extract_archive
from app.db import Base, engine
from app.main import app
from app.project import github_reference, project_scan
from app.website import parse_url, phishing_scan, request_site, validate_target, website_scan


def zipped(files, *, compression=zipfile.ZIP_STORED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression) as archive:
        for name, content in files:
            archive.writestr(name, content)
    return stream.getvalue()


SAMPLE_PROJECT = [
    ("sample/main.py", "# TODO mark for cleanup\nimport hashlib\ndef make_digest(value):\n    return hashlib.md5(value).hexdigest()\n"),
    ("sample/tests/test_main.py", "def test_available():\n    assert True\n"),
    ("sample/openapi.json", '{"openapi":"3.1.0","paths":{"/health":{"get":{}}}}'),
    ("sample/coverage.json", '{"totals":{"percent_covered":73.5}}'),
    ("sample/package.json", '{"dependencies":{"react":"19.3.1"}, "scripts":{"build":"exit 1"},"license":"MIT"}'),
]


class SafetyTests(unittest.TestCase):
    def test_archive_restrictions(self):
        link = zipfile.ZipInfo("link.txt")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for bad in [
            zipped([("../outside.txt", "ordinary text")]),
            zipped([(link, "some-other-file")]),
            zipped([("project.txt", "a"), ("PROJECT.txt", "b")]),
            zipped([("large.txt", "a" * (1024 * MAX_RATIO))], compression=zipfile.ZIP_DEFLATED),
            b"not a ZIP archive",
        ]:
            with tempfile.TemporaryDirectory() as output, self.assertRaises(ScanError):
                extract_archive(bad, Path(output))

    def test_reference_and_targets(self):
        self.assertEqual(github_reference("https://github.com/octocat/Hello-World.git"), ("octocat", "Hello-World"))
        for url in ("http://github.com/a/b", "https://github.com:443/a/b", "https://github.com/a/b/issues", "https://example.org/a/b"):
            with self.assertRaises(ScanError):
                github_reference(url)
        for url in ("http://127.0.0.1", "https://localhost.local", "https://10.0.0.1", "https://[::1]", "https://[ff02::1]"):
            with self.assertRaises(ScanError):
                validate_target(url)

    @patch("app.website.reputation_lookup")
    def test_reputation_override_and_credential_redaction(self, lookup):
        lookup.return_value = {"status": "matched", "threat_types": ["SOCIAL_ENGINEERING"]}
        url, _, flags = parse_url("https://example.org/sign-in", allow_credentials=True)
        self.assertEqual(phishing_scan(url, flags, True)["verdict"], "Known phishing listing")
        url, _, flags = parse_url("https://user:sample@example.org/path", allow_credentials=True)
        self.assertNotIn("sample", url)
        self.assertEqual(phishing_scan(url, flags, True)["verdict"], "Suspicious indicators")
        lookup.assert_called_once()

    def test_head_transport_observes_real_response(self):
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(204)
                self.send_header("X-Observed-Host", self.headers["Host"])
                self.end_headers()

            def log_message(self, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                with patch("app.website.resolve_public", return_value=[ipaddress.ip_address("127.0.0.1")]):
                    status, headers, tls = request_site(f"http://example.org:{port}/", time.monotonic() + 3)
                self.assertEqual(status, 204)
                self.assertEqual(headers["X-Observed-Host"], f"example.org:{port}")
                self.assertEqual(tls, {})
            finally:
                server.shutdown()
                thread.join(timeout=2)

    @patch("app.website.request_site")
    def test_passive_observations_and_blocked_redirect(self, request):
        first = Message()
        first["Location"] = "https://example.com/home"
        final = Message()
        final["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        final["Set-Cookie"] = "session=redact-me; Secure; HttpOnly"
        final["Strict-Transport-Security"] = "max-age=31536000"
        tls = {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "expires": "2099-01-01T00:00:00+00:00"}
        request.side_effect = [(301, first, {}), (200, final, tls)]
        result = website_scan("http://example.com/", ["headers", "cookies", "transport", "redirects"])
        self.assertEqual(len(result["redirects"]), 2)
        self.assertTrue(result["headers"]["Frame protection"])
        self.assertEqual(result["cookies"][0]["missing"], ["samesite"])
        self.assertNotIn("redact-me", str(result))
        first.replace_header("Location", "http://127.0.0.1/")
        request.reset_mock()
        request.side_effect = [(301, first, {})]
        with self.assertRaises(ScanError):
            website_scan("https://example.com/", ["redirects"])
        request.assert_called_once()

    @patch("app.project.dependency_metadata", return_value={"checked": 0, "eligible": 1})
    @patch("app.project.fetch_json")
    def test_static_evidence_and_advisories(self, query, _metadata):
        query.return_value = {"results": [{"vulns": [{"id": "OSV-TEST", "modified": "2025-12-20T00:00:00Z"}]}]}
        result = project_scan(zipped(SAMPLE_PROJECT))
        self.assertEqual(result["languages"]["Python"], 2)
        self.assertEqual(result["frameworks"], ["React"])
        self.assertEqual(result["functionality"]["test_count"], 1)
        self.assertEqual(result["functionality"]["coverage"][0]["percent"], 73.5)
        self.assertEqual(result["functionality"]["contracts"][0]["paths"], 1)
        self.assertEqual(result["dependency_intelligence"]["advisories"][0]["id"], "OSV-TEST")
        self.assertTrue(any("Weak digest" in item["title"] for item in result["findings"]))
        self.assertLess(result["score"], 100)
        self.assertNotIn("exit 1", str(result))


class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            # Cross-repository integration tests use a disposable database migrated separately.
            return
        Base.metadata.create_all(engine)

    def setUp(self):
        self.context = TestClient(app)
        self.client = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        self.origin = {"Origin": "http://testserver"}

    def register(self, email, client=None):
        client = client or self.client
        response = client.post("/api/v1/auth/register", json={"name": "Test Reviewer", "email": email, "password": "a-valid-test-password-12"}, headers=self.origin)
        self.assertEqual(response.status_code, 201, response.text)
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        return response

    def job(self, initial, client=None):
        client = client or self.client
        self.assertEqual(initial.status_code, 202, initial.text)
        item = initial.json()
        self.assertEqual(item["status"], "pending")
        path = f"/api/v1/assessments/{item['id']}"
        for _ in range(32):
            response = client.get(path)
            self.assertEqual(response.status_code, 200, response.text)
            item = response.json()
            if item["status"] in ("completed", "failed"):
                break
            time.sleep(0.2)
        self.assertEqual(item["status"], "completed", item)
        return path, item["results"]

    def test_auth_authorization_phishing_and_pdf(self):
        base = "/api/v1/assessments"
        self.assertEqual(self.client.get(base + "/").status_code, 401)
        self.register("first@example.org")
        self.assertEqual(self.client.get(base + "/", follow_redirects=False).json()["items"], [])
        self.assertEqual(self.client.get(base, follow_redirects=False).json()["items"], [])
        self.assertEqual(self.client.get(base + "/invalid-id").status_code, 422)
        self.assertEqual(self.client.post(base + "/phishing", headers={"Origin": "https://foreign.example"}, json={"url": "example.org"}).status_code, 403)
        path, report = self.job(self.client.post(base + "/phishing", headers=self.origin, json={"url": "https://paypa1.example.org/login"}))
        self.assertEqual(report["verdict"], "Suspicious indicators")
        self.assertEqual(self.client.get(base + "/overview").json()["completed"], 1)
        pdf = self.client.get(path + "/pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        with TestClient(app) as other:
            self.register("other@example.org", other)
            self.assertEqual(other.get(path).status_code, 404)
            self.assertEqual(other.get(path + "/pdf").status_code, 404)
            self.assertEqual(other.get(base + "/").json()["items"], [])
        self.assertEqual(self.client.post("/api/v1/auth/session/logout", headers=self.origin).status_code, 204)
        self.assertEqual(self.client.get(base + "/").status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/session/login", headers=self.origin, json={"email": "first@example.org", "password": "wrong-password"}).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/session/login", headers=self.origin, json={"email": "first@example.org", "password": "a-valid-test-password-12"}).status_code, 200)

    def test_shield_service_explicit_opt_in_and_legacy_compatibility(self):
        from app.shield_client import ShieldAssessmentError
        import secrets

        base = "/api/v1/assessments"
        route = base + "/phishing/shield"
        config = route + "/configuration"
        self.assertEqual(self.client.post(route, headers=self.origin, json={
            "url": "https://example.org", "assessment_consent": True}).status_code, 401)
        self.register("shield-origin-review@example.org")
        with patch.dict(os.environ, {"DEVGUARD_SHIELD_ENABLED": "false"}):
            self.assertEqual(self.client.get(config).json(), {"configured": False, "mode": "origin_only"})
            self.assertEqual(self.client.post(route, headers=self.origin, json={
                "url": "https://example.org", "assessment_consent": True}).status_code, 503)
        credentials = {"DEVGUARD_SHIELD_ENABLED": "true",
                       "DEVGUARD_SHIELD_SERVICE_TOKEN": "ubix_dg1_" + secrets.token_urlsafe(32)}
        report = {"engine": "Shield phishing rules v1", "origin": "https://paypa1.example.org",
                  "host": "paypa1.example.org", "verdict": "Suspicious indicators",
                  "findings": [{"module": "Phishing signals", "severity": "medium",
                                "title": "Hostname resembles paypal outside its listed domains",
                                "evidence": "paypa1.example.org", "location": "",
                                "recommendation": "Verify the destination."}],
                  "reputation": {"status": "skipped", "threat_types": [], "reason": "consent_required"},
                  "notes": ["Heuristics are not proof of safety."]}
        with patch.dict(os.environ, credentials), patch("app.queue.scan_origin", return_value=report) as scan:
            self.assertEqual(self.client.get(config).json(), {"configured": True, "mode": "origin_only"})
            with TestClient(app) as scoped:
                login = scoped.post("/api/v1/auth/shield/login", json={
                    "email": "shield-origin-review@example.org", "password": "a-valid-test-password-12"})
                self.assertEqual(login.status_code, 200, login.text)
                headers = {"Authorization": "Bearer " + login.json()["access_token"]}
                self.assertEqual(scoped.get(config, headers=headers).status_code, 403)
                self.assertEqual(scoped.post(route, headers=headers, json={
                    "url": "https://example.org", "assessment_consent": True}).status_code, 403)
            for body, status in [
                ({"url": "https://example.org"}, 422),
                ({"url": "https://example.org", "assessment_consent": False}, 403),
                ({"url": "https://example.org", "assessment_consent": "true"}, 422),
                ({"url": "https://user:password@example.org", "assessment_consent": True}, 422),
                ({"url": "http://127.0.0.1", "assessment_consent": True}, 422),
            ]:
                self.assertEqual(self.client.post(route, headers=self.origin, json=body).status_code, status)
            scan.assert_not_called()
            path, result = self.job(self.client.post(route, headers=self.origin, json={
                "url": "https://paypa1.example.org/private?token=synthetic", "assessment_consent": True,
            }))
            scan.assert_called_once_with("https://paypa1.example.org", assessment_consent=True,
                                         source_had_credentials=False, reputation_consent=False)
            self.assertEqual(result["engine"], "Shield phishing rules v1")
            item = self.client.get(path).json()
            self.assertEqual(item["source_reference"], "https://paypa1.example.org")
            self.assertNotIn("synthetic", str(item))
            self.assertNotIn("/private", str(item))
            _, result = self.job(self.client.post(base + "/phishing", headers=self.origin,
                json={"url": "https://user:synthetic-secret@example.org"}))
            self.assertEqual(result["verdict"], "Suspicious indicators")
            scan.assert_called_once()
        with patch.dict(os.environ, credentials), patch("app.queue.scan_origin",
                side_effect=ShieldAssessmentError("unavailable")) as scan:
            initial = self.client.post(route, headers=self.origin, json={
                "url": "https://example.org", "assessment_consent": True, "reputation_consent": True})
            self.assertEqual(initial.status_code, 202, initial.text)
            path = f"{base}/{initial.json()['id']}"
            for _ in range(32):
                item = self.client.get(path).json()
                if item["status"] in ("completed", "failed"):
                    break
                time.sleep(0.2)
            self.assertEqual(item["status"], "failed")
            self.assertIn("No Shield assessment was completed", item["error_message"])
            scan.assert_called_once_with("https://example.org", assessment_consent=True,
                                         source_had_credentials=False, reputation_consent=True)

    def test_project_submission_and_website_tier(self):
        self.register("project@example.org")
        base = "/api/v1/assessments"
        headers = {**self.origin, "Content-Type": "application/zip"}
        self.assertEqual(self.client.post(base + "/zip", headers=headers, content=b"invalid").status_code, 422)
        self.assertEqual(self.client.post(base + "/zip", headers=headers, content=b"x" * (15 * 1024 * 1024 + 1)).status_code, 413)
        _, result = self.job(self.client.post(base + "/zip?filename=sample.zip", headers=headers, content=zipped(SAMPLE_PROJECT[:-1])))
        self.assertEqual(result["files"], 4)
        self.assertEqual(self.client.post(base + "/github", headers=self.origin, json={"url": "https://example.org/user/repo"}).status_code, 422)
        with patch("app.queue.github_archive", return_value=zipped(SAMPLE_PROJECT[:-1])) as download:
            self.job(self.client.post(base + "/github", headers=self.origin, json={"url": "https://github.com/example-user/repo"}))
            download.assert_called_once_with("https://github.com/example-user/repo")
        self.assertEqual(self.client.post(base + "/website", headers=self.origin, json={"url": "https://example.org", "authorized": False}).status_code, 422)
        self.assertEqual(self.client.post(base + "/website", headers=self.origin, json={"url": "https://example.org", "authorized": True, "checks": ["cookies"]}).status_code, 403)
        response = Message()
        response["X-Content-Type-Options"] = "nosniff"
        with patch("app.website.request_site", return_value=(200, response, {})):
            _, result = self.job(self.client.post(base + "/website", headers=self.origin, json={"url": "https://example.org", "authorized": True, "checks": ["headers"]}))
            self.assertTrue(result["headers"]["X-Content-Type-Options"])
        self.assertEqual(self.client.get(base + "/?kind=website").json()["items"][0]["source_type"], "website")

    def test_quota_window_and_billing_config(self):
        from app.db import Session, User
        from sqlalchemy import update

        profile = self.register("quota@example.org").json()
        with Session.begin() as db:
            db.execute(update(User).where(User.id == profile["id"]).values(scans_used=10))
        response = self.client.post("/api/v1/assessments/phishing", headers=self.origin, json={"url": "https://example.org"})
        self.assertEqual(response.status_code, 429)
        with patch("app.billing.STRIPE_SECRET_KEY", ""):
            response = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin, json={})
            self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
