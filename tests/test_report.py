
"""Tests for PDF evidence report generation."""

import json
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.report import generate_pdf


class TestPDFReport(unittest.TestCase):

    def setUp(self):
        self.assessment = json.loads(
            Path("examples/before.json").read_text(
                encoding="utf-8"
            )
        )

    def test_pdf_created(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.pdf"

            result = generate_pdf(
                self.assessment, output
            )

            self.assertTrue(result.exists())
            self.assertGreater(result.stat().st_size, 100)

    def test_pdf_header(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.pdf"

            generate_pdf(self.assessment, output)

            with output.open("rb") as file:
                self.assertEqual(file.read(5), b"%PDF-")

    def test_invalid_assessment_rejected(self):
        invalid = dict(self.assessment)
        invalid["schema_version"] = 999

        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "invalid.pdf"

            with self.assertRaises(ValueError):
                generate_pdf(invalid, output)

            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
