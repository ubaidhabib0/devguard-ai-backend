"""Queue migration gate; preserve rollback and never silently replace an outage."""
import unittest
from unittest.mock import Mock, patch

from app.archive import ScanError
from app.queue import run_job

SOURCE = "https://example.org"
OPTIONS = {"flags":{"credentials":False,"unusual_port":False}, "reputation":False,
           "analysis_url":SOURCE}


class ShieldQueueTests(unittest.TestCase):
    def test_disabled_uses_existing_engine(self):
        with patch("app.queue.shield_client.enabled", return_value=False), \
             patch("app.queue.shield_client.scan") as remote, \
             patch("app.queue.phishing_scan", return_value={"verdict":"legacy"}) as legacy:
            progress=Mock()
            self.assertEqual(run_job("phishing",SOURCE,OPTIONS,None,progress), {"verdict":"legacy"})
            progress.assert_called_once_with(55)
            legacy.assert_called_once_with(SOURCE, OPTIONS["flags"], False)
            remote.assert_not_called()

    def test_enabled_uses_remote_and_never_runs_legacy(self):
        with patch("app.queue.shield_client.enabled", return_value=True), \
             patch("app.queue.shield_client.scan", return_value={"contract_version":1}) as remote, \
             patch("app.queue.phishing_scan") as legacy:
            self.assertEqual(run_job("phishing",SOURCE,OPTIONS,None,Mock()), {"contract_version":1})
            remote.assert_called_once_with(SOURCE,OPTIONS)
            legacy.assert_not_called()

    def test_remote_outage_is_failure_not_legacy_verdict(self):
        with patch("app.queue.shield_client.enabled", return_value=True), \
             patch("app.queue.shield_client.scan", side_effect=ScanError("Shield unavailable")), \
             patch("app.queue.phishing_scan") as legacy:
            with self.assertRaisesRegex(ScanError,"Shield unavailable"):
                run_job("phishing",SOURCE,OPTIONS,None,Mock())
            legacy.assert_not_called()

    def test_website_uses_unchanged_scanner(self):
        with patch("app.queue.shield_client.enabled") as flag, \
             patch("app.queue.website_scan", return_value={"kind":"website"}) as website:
            self.assertEqual(run_job("website",SOURCE,{"checks":["headers"]},None,Mock()), {"kind":"website"})
            website.assert_called_once_with(SOURCE,["headers"])
            flag.assert_not_called()


if __name__ == "__main__":
    unittest.main()
