"""Session 21B: adversarial saved-evidence acceptance tests.

Every file is synthetic and created inside a disposable temporary directory.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.__main__ import main as cli_main
from security_evidence_reporter.history import load_saved_assessment, list_saved_assessments
from security_evidence_reporter.integrity import create_fingerprint, fingerprint_path
from security_evidence_reporter.proof_bundle import create_proof_bundle
from security_evidence_reporter.verified_loader import MAX_ASSESSMENT_BYTES, load_verified
from security_evidence_reporter.verification import inspect_assessment


def fake_assessment(aid, time, status):
    return {
        "schema_version": 1,
        "assessment_id": aid,
        "created_at": time,
        "system": {"os": "Linux", "hostname": "test-host"},
        "findings": [{"check_id": "linux.demo", "status": status, "evidence": {}}],
    }


class VerifiedLoaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="remeditrace-21b-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.before = self.root / "assessment-before.json"
        self.after = self.root / "assessment-after.json"
        self.before.write_text(json.dumps(fake_assessment(
            "a1", "2026-11-06T10:00:00+00:00", "warning")), encoding="utf-8")
        self.after.write_text(json.dumps(fake_assessment(
            "a2", "2026-11-06T11:00:00+00:00", "pass")), encoding="utf-8")

    def run_cli(self, args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["remeditrace", *args]):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    cli_main()
                except SystemExit as exc:
                    return exc.code, stdout.getvalue(), stderr.getvalue()
        return 0, stdout.getvalue(), stderr.getvalue()

    def test_01_match_accepts_original_bytes(self):
        create_fingerprint(self.before)
        saved = load_verified(self.before)
        self.assertEqual(saved.fingerprint_status, "match")
        self.assertEqual(saved.raw_bytes, self.before.read_bytes())
        self.assertEqual(saved.sidecar_bytes, fingerprint_path(self.before).read_bytes())
        self.assertEqual(saved.assessment["assessment_id"], "a1")

    def test_02_legacy_is_distinct_not_authenticated(self):
        saved = load_verified(self.before)
        self.assertEqual(saved.fingerprint_status, "missing")
        self.assertIsNone(saved.sidecar_bytes)

    def test_03_mismatch_rejected_even_valid_json(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "Fingerprint mismatch"):
            load_verified(self.before)

    def test_04_bad_fingerprint_rejected(self):
        fingerprint_path(self.before).write_text("not a hash", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "Invalid SHA-256"):
            load_verified(self.before)

    def test_05_extra_data_in_manifest_rejected(self):
        fingerprint_path(self.before).write_text("0" * 64 + "\nextra", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "Invalid SHA-256"):
            load_verified(self.before)

    def test_06_symlink_assessment_rejected(self):
        link = self.root / "linked.json"
        link.symlink_to(self.before)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            load_verified(link)

    def test_07_symlink_fingerprint_rejected(self):
        link = fingerprint_path(self.before)
        target = self.root / "digest.txt"
        target.write_text("0" * 64 + "\n", encoding="ascii")
        link.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            load_verified(self.before)

    def test_08_broken_symlink_fingerprint_not_treated_as_legacy(self):
        fingerprint_path(self.before).symlink_to(self.root / "nonexistent")
        with self.assertRaisesRegex(ValueError, "Symlink"):
            load_verified(self.before)

    def test_09_oversized_assessment_refused(self):
        with self.before.open("wb") as handle:
            handle.truncate(MAX_ASSESSMENT_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "size limit"):
            load_verified(self.before)

    def test_10_absent_file_refused(self):
        self.before.unlink()
        with self.assertRaisesRegex(ValueError, "does not exist"):
            load_verified(self.before)

    def test_11_bad_json_refused_with_matching_sidecar(self):
        self.before.write_bytes(b"{nope}")
        create_fingerprint(self.before)
        with self.assertRaisesRegex(ValueError, "Invalid assessment JSON"):
            load_verified(self.before)

    def test_12_schema_invalid_refused(self):
        self.before.write_text('{}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_verified(self.before)

    def test_13_history_load_rejects_tampering(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "Fingerprint mismatch"):
            load_saved_assessment(self.before)

    def test_14_history_listing_skips_tampering(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        entries, skipped = list_saved_assessments(self.root)
        self.assertEqual((len(entries), skipped), (1, 1))
        self.assertEqual(entries[0].path, self.after)

    def test_15_cli_report_rejects_mismatch_before_writing_pdf(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        output = self.root / "should-not-exist.pdf"
        status, _stdout, stderr = self.run_cli([
            "report", str(self.before), "--output", str(output),
        ])
        self.assertEqual(status, 2)
        self.assertIn("Fingerprint mismatch", stderr)
        self.assertFalse(output.exists())

    def test_16_cli_compare_rejects_mismatch(self):
        create_fingerprint(self.before)
        create_fingerprint(self.after)
        self.after.write_bytes(self.after.read_bytes() + b" ")
        status, _stdout, stderr = self.run_cli([
            "compare", str(self.before), str(self.after),
        ])
        self.assertEqual(status, 2)
        self.assertIn("Fingerprint mismatch", stderr)

    def test_17_cli_compare_allows_matched_evidence(self):
        create_fingerprint(self.before)
        create_fingerprint(self.after)
        status, stdout, stderr = self.run_cli([
            "compare", str(self.before), str(self.after),
        ])
        self.assertEqual(status, 0, stderr)
        self.assertIn("Comparison complete", stdout)
        self.assertNotIn("WARNING", stdout)

    def test_18_cli_legacy_warns(self):
        status, stdout, stderr = self.run_cli([
            "compare", str(self.before), str(self.after),
        ])
        self.assertEqual(status, 0, stderr)
        self.assertIn("Legacy", stdout)
        self.assertIn("cannot be verified", stdout)

    def test_19_cli_pdf_legacy_warns(self):
        pdf = self.root / "legacy.pdf"
        status, stdout, stderr = self.run_cli([
            "report", str(self.before), "--output", str(pdf),
        ])
        self.assertEqual(status, 0, stderr)
        self.assertIn("Legacy", stdout)
        self.assertTrue(pdf.is_file())

    def test_20_proof_bundle_rejects_mismatch_via_same_loader(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        output = self.root / "no-bundle.zip"
        with self.assertRaisesRegex(ValueError, "Fingerprint mismatch"):
            create_proof_bundle(self.before, self.after, output)
        self.assertFalse(output.exists())

    def test_21_schema_verification_remains_diagnostic(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        result = inspect_assessment(self.before)
        self.assertEqual(result.fingerprint_status, "mismatch")
        self.assertEqual(result.schema_status, "valid")
        self.assertTrue(result.has_problem)

    def test_22_read_only_intact(self):
        create_fingerprint(self.before)
        before_json = self.before.read_bytes()
        before_sha = fingerprint_path(self.before).read_bytes()
        load_verified(self.before)
        self.assertEqual(self.before.read_bytes(), before_json)
        self.assertEqual(fingerprint_path(self.before).read_bytes(), before_sha)


if __name__ == "__main__":
    unittest.main()
