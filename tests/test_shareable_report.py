"""Privacy tests: only controlled text may reach the shareable PDF renderer."""
import copy
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter import shareable_report as sr
from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.verified_loader import load_verified

SECRET = "PRIVATE_SENTINEL_123456789"


class ShareableReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.before = self.root / "before.json"
        self.after = self.root / "after.json"
        self.sample = {
            "schema_version": 1, "assessment_id": SECRET + "-before",
            "created_at": "2026-11-26T09:00:00+00:00",
            "system": {"os": SECRET, "hostname": SECRET, "release": SECRET},
            "findings": [
                {"check_id": "linux.firewalld.service", "status": "warning",
                 "title": SECRET, "summary": SECRET, "recommendation": SECRET,
                 "evidence": {SECRET: {"nested": [SECRET]}}},
                {"check_id": SECRET, "status": "unknown", "evidence": {"raw": SECRET}},
            ], "extra": SECRET,
        }
        later = copy.deepcopy(self.sample)
        later["assessment_id"] = SECRET + "-after"
        later["created_at"] = "2026-11-26T10:00:00+00:00"
        later["findings"][0]["status"] = "pass"
        self.before.write_text(json.dumps(self.sample))
        self.after.write_text(json.dumps(later))
        create_fingerprint(self.before)
        self.a, self.b = load_verified(self.before), load_verified(self.after)

    def capture(self, comparison=False):
        with patch.object(sr, "_render") as render:
            if comparison:
                sr.generate_shareable_comparison_pdf(self.a, self.b, self.root / "share.pdf")
            else:
                sr.generate_shareable_pdf(self.a, self.root / "share.pdf")
        return str(render.call_args.args[1:])

    def test_assessment_omits_arbitrary_text(self):
        self.assertNotIn(SECRET, self.capture())

    def test_comparison_omits_arbitrary_text(self):
        self.assertNotIn(SECRET, self.capture(True))

    def test_no_source_hashes_or_dates(self):
        text = self.capture(True)
        for snapshot in (self.a, self.b):
            self.assertNotIn(hashlib.sha256(snapshot.raw_bytes).hexdigest(), text)
            self.assertNotIn(snapshot.assessment["created_at"], text)

    def test_assessment_known_label_and_counts(self):
        text = self.capture()
        self.assertIn("Firewall service state", text)
        self.assertIn("['WARNING', '1']", text)
        self.assertIn("['UNKNOWN', '1']", text)
        self.assertIn("1 unlisted findings", text)

    def test_comparison_known_status_and_classification(self):
        text = self.capture(True)
        self.assertIn("['Firewall service state', 'WARNING', 'PASS', 'Improved status']", text)
        self.assertIn("1 unlisted changes", text)

    def test_source_dispositions(self):
        text = self.capture(True)
        self.assertIn("MATCH -", text)
        self.assertIn("MISSING -", text)

    def test_bad_snapshot_refused_without_render(self):
        with patch.object(sr, "_render") as render:
            with self.assertRaises(ValueError):
                sr.generate_shareable_pdf(replace(self.a, sidecar_bytes=b"0" * 64), self.root / "bad.pdf")
            render.assert_not_called()

    def test_dict_only_refused(self):
        with self.assertRaises(ValueError):
            sr.generate_shareable_pdf(self.sample, self.root / "bad.pdf")

    def test_comparison_rejects_wrong_order(self):
        with self.assertRaises(ValueError):
            sr.generate_shareable_comparison_pdf(self.b, self.a, self.root / "bad.pdf")
        self.assertFalse((self.root / "bad.pdf").exists())

    def test_actual_pdf_publication(self):
        for path in (sr.generate_shareable_pdf(self.a, self.root / "one.pdf"),
                     sr.generate_shareable_comparison_pdf(self.a, self.b, self.root / "two.pdf")):
            self.assertTrue(path.read_bytes().startswith(b"%PDF-"))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_no_overwrite(self):
        path = self.root / "existing.pdf"
        path.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            sr.generate_shareable_pdf(self.a, path)
        self.assertEqual(path.read_bytes(), b"keep")

    def test_original_files_unchanged(self):
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        sr.generate_shareable_comparison_pdf(self.a, self.b, self.root / "share.pdf")
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content)

    def test_unknown_only_does_not_render_identifier(self):
        data = copy.deepcopy(self.sample)
        data["findings"] = data["findings"][1:]
        path = self.root / "unknown.json"
        path.write_text(json.dumps(data))
        with patch.object(sr, "_render") as render:
            sr.generate_shareable_pdf(load_verified(path), self.root / "share.pdf")
        text = str(render.call_args.args[1:])
        self.assertNotIn(SECRET, text)
        self.assertIn("1 unlisted findings", text)

    def test_privacy_notice_and_limits(self):
        self.assertIn("Review before sharing", sr.NOTICE)
        self.assertIn("not anonymous", sr.NOTICE)
        self.assertIn("not PDF integrity", sr.LIMITS)


if __name__ == "__main__":
    unittest.main()
