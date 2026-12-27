"""PDF provenance tests with fictional evidence; no new dependencies."""
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter import report, comparison_report
from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.report_provenance import describe_source, PDF_ASSURANCE
from security_evidence_reporter.proof_bundle import create_proof_bundle


class ReportProvenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.before = self.root / "before.json"
        self.after = self.root / "after.json"
        for p in (self.before, self.after):
            p.write_bytes((Path("examples") / p.name).read_bytes())
        create_fingerprint(self.before)
        self.a = load_verified(self.before)
        self.b = load_verified(self.after)

    def test_exact_raw_digest_and_match(self):
        data, lines = describe_source(self.a.assessment, self.a)
        self.assertEqual(data, self.a.assessment)
        self.assertIn(hashlib.sha256(self.before.read_bytes()).hexdigest(), lines[0])
        self.assertIn("MATCH", lines[1])

    def test_missing_fingerprint_not_promoted(self):
        _, lines = describe_source(self.b.assessment, self.b)
        self.assertIn("MISSING", lines[1])
        self.assertFalse(self.after.with_suffix(".json.sha256").exists())

    def test_dictionary_only_unavailable(self):
        _, lines = describe_source(self.a.assessment)
        self.assertTrue(all("unavailable" in line for line in lines))

    def test_mismatched_assessment_rejected(self):
        with self.assertRaises(ValueError):
            describe_source(self.b.assessment, self.a)

    def test_inconsistent_sidecar_rejected(self):
        bad = replace(self.a, sidecar_bytes=b"0" * 64)
        with self.assertRaises(ValueError):
            describe_source(bad.assessment, bad)

    def test_forged_match_without_sidecar_rejected(self):
        bad = replace(self.b, fingerprint_status="match")
        with self.assertRaises(ValueError):
            describe_source(bad.assessment, bad)

    def test_type_difference_rejected(self):
        data = dict(self.a.assessment, schema_version=True)
        with self.assertRaises(ValueError):
            describe_source(data, self.a)

    def test_assessment_pdf_renders_source_and_assurance(self):
        with patch.object(report, "Paragraph", wraps=report.Paragraph) as paragraph:
            output = report.generate_pdf(self.a.assessment, self.root / "report.pdf", source_snapshot=self.a)
        text = " ".join(str(call.args[0]) for call in paragraph.call_args_list)
        self.assertIn(hashlib.sha256(self.a.raw_bytes).hexdigest(), text)
        self.assertIn(PDF_ASSURANCE, text)
        self.assertIn("Result Explanation", text)
        self.assertTrue(output.read_bytes().startswith(b"%PDF-"))

    def test_comparison_pdf_renders_both_sources(self):
        with patch.object(comparison_report, "Paragraph", wraps=comparison_report.Paragraph) as paragraph:
            output = comparison_report.generate_comparison_pdf(self.a.assessment, self.b.assessment, self.root / "comparison.pdf", source_snapshots=(self.a, self.b))
        text = " ".join(str(call.args[0]) for call in paragraph.call_args_list)
        for source in (self.a, self.b):
            self.assertIn(hashlib.sha256(source.raw_bytes).hexdigest(), text)
        self.assertIn("MATCH", text)
        self.assertIn("MISSING", text)
        self.assertIn(PDF_ASSURANCE, text)
        self.assertTrue(output.read_bytes().startswith(b"%PDF-"))

    def test_proof_pdf_receives_original_snapshots(self):
        with patch("security_evidence_reporter.proof_bundle.generate_comparison_pdf", wraps=comparison_report.generate_comparison_pdf) as render:
            create_proof_bundle(self.before, self.after, self.root / "proof.zip")
        self.assertEqual(render.call_args.kwargs["source_snapshots"], (self.a, self.b))

    def test_invalid_snapshot_never_publishes(self):
        output = self.root / "bad.pdf"
        with self.assertRaises(ValueError):
            report.generate_pdf(self.a.assessment, output, source_snapshot=self.b)
        self.assertFalse(output.exists())

    def test_no_original_bytes_claim_for_dict_pdf(self):
        with patch.object(report, "Paragraph", wraps=report.Paragraph) as paragraph:
            report.generate_pdf(self.a.assessment, self.root / "dict.pdf")
        text = " ".join(str(call.args[0]) for call in paragraph.call_args_list)
        self.assertIn("no original byte snapshot supplied", text)
        self.assertNotIn(hashlib.sha256(self.a.raw_bytes).hexdigest(), text)


if __name__ == "__main__":
    unittest.main()
