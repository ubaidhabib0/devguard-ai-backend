"""Offline contract/security tests for the Shield service consumer."""
import json
import os
import secrets
import unittest
from unittest.mock import patch

import httpx

from app.shield_client import ENDPOINT, MAX_RESPONSE_BYTES, ShieldAssessmentError, scan_origin


class ShieldClientTests(unittest.TestCase):
    def setUp(self):
        self.token = "ubix_dg1_" + secrets.token_urlsafe(32)
        self.env = patch.dict(os.environ, {
            "DEVGUARD_SHIELD_ENABLED": "true", "DEVGUARD_SHIELD_SERVICE_TOKEN": self.token,
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.requests = []
        self.report = {
            "engine": "Shield phishing rules v1", "host": "example.org", "origin": "https://example.org",
            "findings": [], "verdict": "No warning signs detected",
            "reputation": {"status": "skipped", "threat_types": [], "reason": "consent_required"},
            "notes": ["Heuristic indicators are not proof that a website is safe."],
        }

    def call(self, *, origin="https://example.org", handler=None, **kwargs):
        def receive(request):
            self.requests.append(request)
            return (handler(request) if handler else httpx.Response(200, json=self.report))
        return scan_origin(origin, _transport=httpx.MockTransport(receive),
                           **({"assessment_consent": True, "source_had_credentials": False} | kwargs))

    def assert_code(self, code, **kwargs):
        with self.assertRaises(ShieldAssessmentError) as ctx:
            self.call(**kwargs)
        self.assertEqual(ctx.exception.code, code)
        self.assertNotIn(self.token, str(ctx.exception))

    def test_fixed_destination_and_minimal_payload(self):
        self.assertEqual(self.call(origin="https://example.org/"), self.report)
        request, = self.requests
        self.assertEqual(str(request.url), ENDPOINT)
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.headers["authorization"], "Bearer " + self.token)
        self.assertEqual(json.loads(request.content), {
            "url": "https://example.org", "assessment_consent": True, "reputation_consent": False,
        })

    def test_disabled_missing_or_invalid_token(self):
        for enabled in ("", "false", "True"):
            with patch.dict(os.environ, {"DEVGUARD_SHIELD_ENABLED": enabled}):
                self.assert_code("disabled")
        for token in ("", "account-session", "ubix_dg1_" + "?" * 43):
            with patch.dict(os.environ, {"DEVGUARD_SHIELD_SERVICE_TOKEN": token}):
                self.assert_code("configuration")
        self.assertFalse(self.requests)

    def test_explicit_consent_and_credentials_flag(self):
        for consent in (False, "true", 1, None):
            self.assert_code("consent", assessment_consent=consent)
        self.assert_code("consent", reputation_consent="true")
        for credentials in (True, None, 0):
            self.assert_code("ineligible", source_had_credentials=credentials)
        self.assertFalse(self.requests)

    def test_reject_sensitive_or_noncanonical_urls_before_outbound_call(self):
        for url in (
            "https://example.org/private", "https://example.org?token=synthetic",
            "https://example.org/?", "https://example.org/#", "https://user:secret@example.org",
            "https://example.org#fragment", "https://EXAMPLE.org", "https://example.org:443",
            "https://example.org\\bad", "http://127.0.0.1", "http://[::1]",
            "https://system.internal", "https://host.local", "file:///etc/passwd",
        ):
            with self.subTest(url=url):
                self.assert_code("ineligible", origin=url)
        self.assertFalse(self.requests)

    def test_distinct_outage_rate_limit_and_rejection(self):
        for status, code in ((301, "unavailable"), (401, "configuration"), (403, "consent"),
                             (422, "rejected"), (429, "rate_limited"), (503, "unavailable")):
            with self.subTest(status=status):
                count = len(self.requests)
                self.assert_code(code, handler=lambda req: httpx.Response(
                    status, headers={"location": "https://example.org"}, text="secret upstream detail"))
                self.assertEqual(len(self.requests), count + 1)  # no redirect or retry

    def test_network_timeout_safe_error(self):
        def timeout(request):
            raise httpx.ReadTimeout("sensitive transport detail", request=request)
        self.assert_code("unavailable", handler=timeout)

    def test_response_size_type_and_encoding(self):
        for response in (
            httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 1), headers={"content-type": "application/json"}),
            httpx.Response(200, text="not JSON"), httpx.Response(200, content=b"{", headers={"content-type": "application/json"}),
            httpx.Response(200, stream=httpx.ByteStream(b"{}"), headers={"content-type": "application/json", "content-encoding": "identity, gzip"}),
        ):
            # Return uncompressed content for the synthetic invalid encoding response.
            self.assert_code("invalid_response", handler=lambda req: response)

    def test_reject_mismatched_or_inconsistent_response(self):
        for updates in (
            {"host": "other.example.org"}, {"origin": "https://example.org/private"},
            {"engine": "unexpected"}, {"verdict": "Known phishing listing"}, {"secret": "unexpected"},
            {"reputation": {"status": "no_match", "threat_types": []}},
            {"reputation": {"status": "matched", "threat_types": []}},
        ):
            with self.subTest(updates=updates):
                self.assert_code("invalid_response", handler=lambda req: httpx.Response(200, json=self.report | updates))

    def test_opt_in_reputation_only_after_independent_consent(self):
        self.report["reputation"] = {"status": "unconfigured", "threat_types": []}
        self.assertEqual(self.call(reputation_consent=True), self.report)
        self.assertTrue(json.loads(self.requests[0].content)["reputation_consent"])


if __name__ == "__main__":
    unittest.main()
