"""No real calls or credentials: validate the optional Shield transport contract."""
import json
import os
import unittest
from unittest.mock import patch

import httpx

from app.archive import ScanError
from app import shield_client

KEY = "s" * 43
ORIGIN = "https://example.org"
REAL_CLIENT = httpx.Client


def report(**overrides):
    return {
        "contract_version": 1, "engine": "Shield phishing rules v1",
        "host": "example.org", "origin": ORIGIN, "findings": [],
        "verdict": "No warning signs detected",
        "reputation": {"status": "skipped", "threat_types": [], "reason": "consent_required"},
        "notes": ["Heuristics cannot certify safety."], **overrides,
    }


def response(data, status=200, **headers):
    return httpx.Response(status, headers={"Content-Type": "application/json", **headers},
                          stream=httpx.ByteStream(json.dumps(data).encode()))


class ShieldClientTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "SHIELD_PHISHING_ENABLED": "false",
            "SHIELD_API_ORIGIN": shield_client.DEFAULT_ORIGIN,
            "SHIELD_DEVGUARD_SERVICE_KEY": KEY,
        })
        env.start()
        self.addCleanup(env.stop)
        self.options = {"flags": {"credentials": False}, "reputation": False,
                        "analysis_url": ORIGIN + "/private?token=synthetic"}

    def transport(self, callback):
        def client(**kwargs):
            self.assertFalse(kwargs["follow_redirects"])
            self.assertFalse(kwargs["trust_env"])
            return REAL_CLIENT(transport=httpx.MockTransport(callback), **kwargs)
        return patch("app.shield_client.httpx.Client", side_effect=client)

    def test_opt_in_flag(self):
        self.assertFalse(shield_client.enabled())
        with patch.dict(os.environ, {"SHIELD_PHISHING_ENABLED": "true"}):
            self.assertTrue(shield_client.enabled())
        with patch.dict(os.environ, {"SHIELD_PHISHING_ENABLED": "typo"}):
            with self.assertRaises(ScanError):
                shield_client.enabled()

    def test_no_consent_sends_only_origin_and_server_credential(self):
        def handler(request):
            self.assertEqual(str(request.url), shield_client.DEFAULT_ORIGIN + shield_client.PATH)
            self.assertEqual(request.headers["x-ubix-devguard-key"], KEY)
            self.assertNotIn("authorization", request.headers)
            self.assertEqual(json.loads(request.content), {
                "url": ORIGIN, "credentials_present": False, "reputation_consent": False})
            return response(report())
        with self.transport(handler):
            result = shield_client.scan(ORIGIN, self.options)
        self.assertEqual(result["contract_version"], 1)
        self.assertNotIn(KEY, json.dumps(result))

    def test_consented_path_and_query_but_not_fragment(self):
        self.options.update(reputation=True, analysis_url=ORIGIN + "/path?token=synthetic#fragment")
        def handler(request):
            self.assertEqual(json.loads(request.content)["url"], ORIGIN + "/path?token=synthetic")
            return response(report(reputation={"status":"no_match","threat_types":[]}))
        with self.transport(handler):
            self.assertEqual(shield_client.scan(ORIGIN, self.options)["reputation"]["status"], "no_match")

    def test_credential_flag_sends_no_path_even_with_consent(self):
        self.options.update(reputation=True, flags={"credentials": True})
        def handler(request):
            self.assertEqual(json.loads(request.content), {
                "url": ORIGIN, "credentials_present": True, "reputation_consent": True})
            finding = {"module":"Phishing signals","severity":"high",
                       "title":"URL contains user information before the host",
                       "evidence":"Actual host: example.org","location":"","recommendation":"Verify the site."}
            return response(report(findings=[finding], verdict="Suspicious indicators",
                                   reputation={"status":"skipped","threat_types":[],"reason":"ineligible_url"}))
        with self.transport(handler):
            self.assertEqual(shield_client.scan(ORIGIN, self.options)["verdict"], "Suspicious indicators")

    def test_credentialless_or_non_https_service_config_fails_before_network(self):
        for settings in ({"SHIELD_DEVGUARD_SERVICE_KEY": ""}, {"SHIELD_API_ORIGIN": "http://example.org"},
                         {"SHIELD_API_ORIGIN": "https://example.org/private"},
                         {"SHIELD_API_ORIGIN": "https://user:key@example.org"}):
            with self.subTest(settings=settings), patch.dict(os.environ, settings), \
                 patch("app.shield_client.httpx.Client") as client:
                with self.assertRaisesRegex(ScanError, "Shield threat screening is unavailable"):
                    shield_client.scan(ORIGIN, self.options)
                client.assert_not_called()

    def test_wrong_authority_not_forwarded(self):
        self.options.update(reputation=True, analysis_url="https://other.example.org/private")
        with patch("app.shield_client.httpx.Client") as client:
            with self.assertRaises(ScanError):
                shield_client.scan(ORIGIN, self.options)
            client.assert_not_called()

    def test_contract_rejects_bad_version_wrong_target_and_impossible_reputation(self):
        for bad in (report(contract_version=2), report(contract_version=True), report(host="other.example.org"),
                    report(origin="https://other.example.org"), report(extra="synthetic"),
                    report(reputation={"status":"no_match","threat_types":[]}),
                    report(verdict="Known phishing listing"), report(findings=[{"bad":"shape"}])):
            with self.subTest(bad=bad), self.transport(lambda request: response(bad)):
                with self.assertRaisesRegex(ScanError, "Shield threat screening is unavailable"):
                    shield_client.scan(ORIGIN, self.options)

    def test_http_and_timeout_fail_closed_without_retry_or_secret_echo(self):
        for status in (302, 401, 422, 429, 503):
            calls = []
            def handler(request):
                calls.append(request)
                return response({"error":KEY}, status=status, Location="https://example.net")
            with self.subTest(status=status), self.transport(handler):
                with self.assertRaises(ScanError) as error:
                    shield_client.scan(ORIGIN, self.options)
                self.assertNotIn(KEY, str(error.exception))
                self.assertEqual(len(calls), 1)
        def timeout(request):
            raise httpx.ReadTimeout("private synthetic URL")
        with self.transport(timeout), self.assertRaisesRegex(ScanError, "Shield threat screening is unavailable"):
            shield_client.scan(ORIGIN, self.options)

    def test_oversized_or_encoded_response_rejected(self):
        for reply in (
            httpx.Response(200, headers={"Content-Type":"application/json"},
                           stream=httpx.ByteStream(b"x" * (shield_client.MAX_RESPONSE_BYTES + 1))),
            response(report(), **{"Content-Encoding":"gzip"}),
        ):
            with self.transport(lambda request: reply), self.assertRaises(ScanError):
                shield_client.scan(ORIGIN, self.options)

    def test_ipv6_origin_canonicalization(self):
        payload, host, origin = shield_client.prepare_payload("https://[2001:0db8::1]:8443", self.options)
        self.assertEqual(host,"2001:db8::1")
        self.assertEqual(payload["url"],origin)
        self.assertEqual(origin,"https://[2001:db8::1]:8443")


if __name__ == "__main__":
    unittest.main()
