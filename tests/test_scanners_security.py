import io
import ipaddress
import json
import struct
import tempfile
import time
import unittest
import zipfile
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

from app.archive import MAX_FILES, ScanError, extract_archive
from app.packages import fetch_json
from app.project import BoundedFindings, project_scan, python_findings
from app.website import DeadlineReader, PinnedConnection, reputation_lookup, request_site, website_scan


def archive_bytes(files, compression=zipfile.ZIP_STORED):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=compression) as archive:
        for name, value in files:
            archive.writestr(name, value)
    return output.getvalue()


def offline_project(files):
    with patch("app.project.osv_results", return_value={"status": "no_exact_versions", "checked": 0, "eligible": 0, "advisories": []}), patch("app.project.dependency_metadata", return_value={"checked": 0, "eligible": 0}):
        return project_scan(archive_bytes(files))


class ArchiveSecurityTests(unittest.TestCase):
    def test_forged_small_entry_count_is_rejected_before_zipfile_allocation(self):
        payload = bytearray(archive_bytes([(f"file-{i}.txt", "") for i in range(MAX_FILES + 1)]))
        end = payload.rfind(b"PK\x05\x06")
        struct.pack_into("<HH", payload, end + 8, 1, 1)
        with tempfile.TemporaryDirectory() as target, patch("app.archive.zipfile.ZipFile") as parser:
            with self.assertRaises(ScanError):
                extract_archive(bytes(payload), Path(target))
            parser.assert_not_called()

    def test_high_memory_compression_and_excessive_paths_are_rejected(self):
        payloads = [
            archive_bytes([("main.py", "print('hello')")], zipfile.ZIP_LZMA),
            archive_bytes([("main.py", "print('hello')")], zipfile.ZIP_BZIP2),
            archive_bytes([("/".join(["a"] * 33) + "/main.py", "pass")]),
            archive_bytes([("a" * 1025, "pass")]),
        ]
        for payload in payloads:
            with self.subTest(size=len(payload)), tempfile.TemporaryDirectory() as target, self.assertRaises(ScanError):
                extract_archive(payload, Path(target))

    def test_stored_and_deflated_projects_remain_supported(self):
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression), tempfile.TemporaryDirectory() as target:
                extract_archive(archive_bytes([("project/main.py", "print('hello')")], compression), Path(target))
                self.assertEqual((Path(target) / "main.py").read_text(), "print('hello')")


class ProjectSecurityTests(unittest.TestCase):
    def test_dependency_source_credentials_are_not_persisted_or_queried(self):
        secret = "not-a-real-password-123"
        files = [
            ("package.json", json.dumps({"dependencies": {"demo": f"https://reader:{secret}@example.org/demo.tgz?token=private"}})),
            ("requirements.txt", f"example @ https://reader:{secret}@example.org/example.whl"),
        ]
        with patch("app.project.fetch_json", return_value={"results": []}) as osv, patch("app.packages.fetch_metadata", side_effect=lambda package: (package, {"status": "unavailable"})):
            report = project_scan(archive_bytes(files))
        serialized = json.dumps(report)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("token=private", serialized)
        self.assertEqual(len(report["dependencies"]), 2)
        self.assertTrue(all(not item["exact"] for item in report["dependencies"]))
        osv.assert_not_called()

    def test_malformed_lockfile_sections_do_not_crash_an_assessment(self):
        report = offline_project([("package-lock.json", json.dumps({"packages": {"": {"dependencies": 2, "devDependencies": True}, "node_modules/demo": {"version": "1.2.3"}}}))])
        self.assertEqual(report["dependencies"][0]["name"], "demo")
        self.assertEqual(report["dependencies"][0]["version"], "1.2.3")

    def test_npm_partial_version_ranges_are_not_queried_as_exact_versions(self):
        with patch("app.project.fetch_json", return_value={"results": [{}]}) as query, patch("app.project.dependency_metadata", return_value={"checked": 0, "eligible": 0}):
            report = project_scan(archive_bytes([("package.json", json.dumps({"dependencies": {"react": "19", "next": "16.1", "express": "4.21.1"}}))]))
        body = query.call_args.kwargs["json"]["queries"]
        self.assertEqual([item["version"] for item in body], ["4.21.1"])
        self.assertEqual(report["dependency_intelligence"]["checked"], 1)

    def test_findings_keep_totals_without_retaining_every_source_match(self):
        findings = BoundedFindings()
        for _ in range(10000):
            findings.append({"severity": "low", "evidence": "review candidate"})
        findings.append({"severity": "high", "evidence": "credential candidate"})
        self.assertLessEqual(len(findings), 1200)
        self.assertEqual(sum(findings.counts.values()), 10001)
        self.assertTrue(any(item["severity"] == "high" for item in findings))
        report = offline_project([("main.js", "eval(untrustedInput);\n" * 10000)])
        self.assertGreaterEqual(report["findings_total"], 10000)
        self.assertLessEqual(len(report["findings"]), 300)

    def test_unquoted_env_secrets_and_private_keys_are_reported_without_values(self):
        report = offline_project([
            (".env", "JWT_SECRET=live-looking-secret-123456\nAPI_KEY=placeholder-example-key\n"),
            ("credentials.pem", "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n"),
        ])
        credentials = [item for item in report["findings"] if item["title"] == "Possible hardcoded credential"]
        self.assertEqual(len(credentials), 2)
        self.assertNotIn("live-looking-secret-123456", json.dumps(report))
        self.assertNotIn("not-a-real-key", json.dumps(report))

    def test_pathological_python_is_skipped_before_ast_allocation(self):
        findings = []
        with patch("app.project.ast.parse") as parse:
            python_findings("x = 1\n" * 15000, "large.py", findings)
            parse.assert_not_called()
        self.assertEqual(findings[0]["title"], "Python parsing limit reached")

    def test_analysis_deadline_fails_with_a_controlled_message(self):
        with patch("app.project.ANALYSIS_SECONDS", -1):
            with self.assertRaisesRegex(ScanError, "time limit"):
                offline_project([("main.py", "print('hello')")])


class NetworkSecurityTests(unittest.TestCase):
    def test_reputation_api_key_is_not_sent_in_the_query_string(self):
        with patch("app.website.WEB_RISK_API_KEY", "test-key-not-a-real-credential"), patch("app.website.fetch_json", return_value={}) as provider:
            self.assertEqual(reputation_lookup("https://example.org/")["status"], "no_match")
        self.assertNotIn("key", provider.call_args.kwargs["params"])
        self.assertEqual(provider.call_args.kwargs["headers"]["X-Goog-Api-Key"], "test-key-not-a-real-credential")

    def test_mixed_public_private_dns_answers_never_connect(self):
        resolver = MagicMock()
        resolver.resolve.side_effect = [
            [SimpleNamespace(address="8.8.8.8"), SimpleNamespace(address="127.0.0.1")],
            [SimpleNamespace(address="2606:4700:4700::1111")],
        ]
        with patch("app.website.dns.resolver.Resolver", return_value=resolver), patch("app.website.PinnedConnection") as connection:
            with self.assertRaises(ScanError):
                request_site("https://example.org/", time.monotonic() + 5)
            connection.assert_not_called()

    def test_connection_pins_validated_ip_without_resolving_hostname_again(self):
        sock = MagicMock()
        with patch("app.website.socket.socket", return_value=sock), patch("app.website.socket.getaddrinfo", side_effect=AssertionError("must not resolve again")):
            connection = PinnedConnection("untrusted.example", 80, ipaddress.ip_address("8.8.8.8"), False, time.monotonic() + 5)
            connection.connect()
            sock.connect.assert_called_once_with(("8.8.8.8", 80))
            connection.close()

    def test_oversized_and_slow_headers_are_rejected(self):
        sock = MagicMock()
        sock.recv.return_value = b"x" * 4096
        with self.assertRaisesRegex(ScanError, "oversized"):
            DeadlineReader(sock, time.monotonic() + 5).readline()
        with self.assertRaisesRegex(ScanError, "timed out"):
            DeadlineReader(sock, time.monotonic() - 1).readline()

    def test_provider_payloads_are_bounded_before_json_decoding(self):
        cases = [({"Content-Encoding": "gzip"}, b"compressed-placeholder"), ({}, b"x" * 1025)]
        for headers, body in cases:
            response = httpx.Response(200, headers=headers, stream=httpx.ByteStream(body), request=httpx.Request("GET", "https://registry.npmjs.org/test/latest"))
            with self.subTest(headers=headers), patch("app.packages.httpx.stream") as stream:
                stream.return_value.__enter__.return_value = response
                with self.assertRaises(ValueError):
                    fetch_json("GET", "https://registry.npmjs.org/test/latest", max_bytes=1024)
        response = httpx.Response(200, stream=httpx.ByteStream(b'{"version":"1.0.0"}'), request=httpx.Request("GET", "https://registry.npmjs.org/test/latest"))
        with patch("app.packages.httpx.stream") as stream:
            stream.return_value.__enter__.return_value = response
            self.assertEqual(fetch_json("GET", "https://registry.npmjs.org/test/latest"), {"version": "1.0.0"})

    def test_ineffective_security_header_values_are_not_marked_protective(self):
        headers = Message()
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors *"
        headers["X-Frame-Options"] = "DENY"
        headers["Strict-Transport-Security"] = "max-age=123garbage"
        headers["Set-Cookie"] = "session=secret-cookie; Secure; HttpOnly; SameSite=invalid"
        tls = {"expires": "2099-01-01T00:00:00+00:00"}
        with patch("app.website.request_site", return_value=(200, headers, tls)):
            report = website_scan("https://example.org/", ["headers", "cookies"])
        self.assertFalse(report["headers"]["Frame protection"])
        self.assertFalse(report["headers"]["Strict-Transport-Security"])
        self.assertIn("samesite", report["cookies"][0]["missing"])
        self.assertNotIn("secret-cookie", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
