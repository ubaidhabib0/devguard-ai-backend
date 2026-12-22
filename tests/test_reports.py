"""Parse real reports independently, verify content, pagination and safe text."""
import datetime
from io import BytesIO
from types import SimpleNamespace
import unittest

from pypdf import PdfReader

from app.reports import export_report


def fixture(**results):
    return SimpleNamespace(project_name="Fixture <b> (file) café \u2603",
                           source_type="zip", source_reference="fixture.zip",
                           id="00000000-0000-0000-0000-000000000001",
                           completed_at=datetime.datetime(2026, 12, 22, tzinfo=datetime.timezone.utc),
                           results={"findings": [], **results})


class ReportRenderingTests(unittest.TestCase):
    def parse(self, data):
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", data[-1024:])
        reader = PdfReader(BytesIO(data), strict=True)
        self.assertGreater(len(reader.pages), 0)
        self.assertEqual(reader.metadata.title, "DevGuard AI Assessment")
        self.assertNotIn("/OpenAction", reader.trailer["/Root"])
        for page in reader.pages:
            self.assertNotIn("/Annots", page)
            self.assertNotIn("/AA", page)
            self.assertEqual(float(page.mediabox.width), 612.0)
            self.assertEqual(float(page.mediabox.height), 792.0)
        return reader, "\n".join(page.extract_text() for page in reader.pages)

    def test_preserves_report_sections_and_literal_untrusted_text(self):
        item = fixture(verdict="Suspicious indicators", reputation={"status":"not_configured"},
                       score=79, score_method="Evidence only", files=7, findings_total=1,
                       dependency_count=3, final_status=200, notes=["Coverage note"],
                       dependency_intelligence={"status": "partial", "checked": 2, "eligible": 3},
                       tls={"protocol":"TLSv1.3", "cipher":"fixture-cipher", "expires":"2027-01-01"},
                       redirects=[{"status":301, "url":"https://example.org/"}],
                       headers={"Content-Security-Policy": True},
                       cookies=[{"name":"fixture-cookie", "missing":["Secure"]}],
                       functionality={"test_count":2, "contracts":[{"path":"openapi.json","paths":3}],
                                      "coverage":[{"path":"coverage.json","percent":73.5}]},
                       findings=[{"severity":"high", "title":"Literal <script> ( )", "location":"src/test.py",
                                  "evidence":"Data not markup: ) Tj /JavaScript \\ marker",
                                  "recommendation":"Use safer calls"}])
        _, extracted = self.parse(export_report(item))
        for expected in ("Fixture <b> (file) café", r"\u2603", "Suspicious indicators",
                         "Reputation: not configured", "Assessment score 79/100",
                         "Evidence only", "Files: 7", "Findings Total: 1",
                         "Dependency Count: 3", "Final Status: 200", "Coverage note",
                         "OSV advisory coverage: partial", "TLSv1.3", "HTTP 301",
                         "Content-Security-Policy: observed", "fixture-cookie: Secure",
                         "Functional evidence: 2 detected test files", "openapi.json",
                         "73.5% reported coverage", "HIGH · Literal <script> ( )",
                         "src/test.py", "Data not markup:", "Use safer calls"):
            self.assertIn(expected, extracted)

    def test_many_findings_long_paths_and_end_of_report_paginate(self):
        item = fixture(findings=[
            {"severity":"medium", "title":f"Finding {i:03d}", "location":"src/"+"a"*300,
             "evidence":"Evidence " + "b"*200, "recommendation":f"Recommendation {i:03d}"}
            for i in range(120)
        ])
        reader, extracted = self.parse(export_report(item))
        self.assertGreater(len(reader.pages), 10)
        self.assertIn("Finding 000", extracted)
        self.assertIn("Recommendation 119", extracted)
        for page in reader.pages:
            self.assertIn("UBIX DevGuard AI", page.extract_text())

    def test_clean_report_retains_explicit_no_findings_message(self):
        _, extracted = self.parse(export_report(fixture()))
        self.assertIn("No findings were recorded in the checks completed.", extracted)


if __name__ == "__main__":
    unittest.main()
