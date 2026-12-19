"""Freeze existing DevGuard phishing behavior before retiring duplicate scans."""
import json
import unittest
from unittest.mock import patch

from app.website import parse_url, phishing_scan

# UBIX synthetic migration contract v1. Keep this suite synchronized in both
# projects until the DevGuard-to-Shield service cutover is verified.
# These are regression expectations, NOT independent real-world accuracy data.
CASES = (
    ("https://paypal.com", "paypal.com", "No warning signs detected", ()),
    ("https://login.microsoftonline.com", "login.microsoftonline.com", "No warning signs detected", ()),
    ("https://support.apple.com", "support.apple.com", "No warning signs detected", ()),
    ("https://github.com", "github.com", "No warning signs detected", ()),
    ("http://example.org", "example.org", "Limited warning signs", (("low", "Unencrypted URL"),)),
    ("https://example.org:8443", "example.org", "Limited warning signs", (("low", "Nonstandard web port"),)),
    ("https://192.0.2.8", "192.0.2.8", "Suspicious indicators", (("medium", "IP address used in place of a domain"),)),
    ("https://[2001:db8::1]", "2001:db8::1", "Suspicious indicators", (("medium", "IP address used in place of a domain"),)),
    ("https://a.b.c.example.org", "a.b.c.example.org", "Limited warning signs", (("low", "Deeply nested hostname"),)),
    ("https://paypa1.example.org", "paypa1.example.org", "Suspicious indicators", (("medium", "Hostname resembles paypal outside its listed domains"),)),
    ("https://microsfot.example.org", "microsfot.example.org", "Suspicious indicators", (("medium", "Hostname resembles microsoft outside its listed domains"),)),
    ("https://apple.com.example.org", "apple.com.example.org", "Suspicious indicators", (("medium", "Hostname resembles apple outside its listed domains"),)),
    ("https://google.example.org", "google.example.org", "Suspicious indicators", (("medium", "Hostname resembles google outside its listed domains"),)),
    ("https://github.example.org", "github.example.org", "Suspicious indicators", (("medium", "Hostname resembles github outside its listed domains"),)),
    ("https://netflix.example.org", "netflix.example.org", "Suspicious indicators", (("medium", "Hostname resembles netflix outside its listed domains"),)),
    ("https://facebook.example.org", "facebook.example.org", "Suspicious indicators", (("medium", "Hostname resembles facebook outside its listed domains"),)),
    ("https://éxample.org", "xn--xample-9ua.org", "Suspicious indicators", (("medium", "Internationalized domain deserves a closer look"),)),
    ("https://fixture:synthetic-secret@example.org", "example.org", "Suspicious indicators", (("high", "URL contains user information before the host"),)),
    ("http://example.org:8080", "example.org", "Suspicious indicators", (("low", "Nonstandard web port"), ("low", "Unencrypted URL"))),
)


class PhishingMigrationContractTests(unittest.TestCase):
    def test_synthetic_legacy_contract_without_network(self):
        with patch("app.website.reputation_lookup") as reputation, patch("app.website.request_site") as visit:
            for raw, host, verdict, signals in CASES:
                with self.subTest(raw=raw):
                    normalized, _, flags = parse_url(raw, allow_credentials=True)
                    result = phishing_scan(normalized, flags, False)
                    self.assertEqual(result["host"], host)
                    self.assertEqual(result["verdict"], verdict)
                    self.assertEqual(tuple((f["severity"], f["title"]) for f in result["findings"]), signals)
                    self.assertEqual(result["reputation"]["status"], "skipped")
                    self.assertNotIn("synthetic-secret", json.dumps(result))
            reputation.assert_not_called()
            visit.assert_not_called()

    def test_consent_and_provider_status_contract(self):
        normalized, _, flags = parse_url("https://shield-fixture.org/path", allow_credentials=True)
        for status, threats, verdict in (
            ("matched", ["SOCIAL_ENGINEERING"], "Known phishing listing"),
            ("no_match", [], "No warning signs detected"),
            ("unavailable", [], "No warning signs detected"),
            ("unconfigured", [], "No warning signs detected"),
        ):
            with self.subTest(status=status), patch("app.website.reputation_lookup", return_value={"status": status, "threat_types": threats}) as lookup:
                result = phishing_scan(normalized, flags, True)
                self.assertEqual(result["reputation"]["status"], status)
                self.assertEqual(result["verdict"], verdict)
                lookup.assert_called_once_with(normalized)
        normalized, _, flags = parse_url("https://fixture:secret@shield-fixture.org", allow_credentials=True)
        with patch("app.website.reputation_lookup") as lookup:
            self.assertEqual(phishing_scan(normalized, flags, True)["reputation"]["status"], "skipped")
            lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
