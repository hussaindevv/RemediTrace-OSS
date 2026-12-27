"""Session 16: verification records and safe mismatch demonstration."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.integrity import create_fingerprint, fingerprint_path
from security_evidence_reporter.verification import (
    export_verification_record,
    inspect_assessment,
    list_verification_records,
    run_safe_tamper_demo,
)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scans = self.root / "assessments"
        self.scans.mkdir()
        self.path = self.scans / "assessment-20261105T123456-12345678.json"
        self.assessment = {
            "schema_version": 1,
            "assessment_id": "test-assessment-123456",
            "created_at": "2026-11-05T12:34:56+00:00",
            "system": {"os": "Linux", "hostname": "demo-only"},
            "findings": [{
                "check_id": "demo.test", "status": "pass", "evidence": {},
            }],
        }
        self.write_assessment()

    def write_assessment(self):
        self.path.write_text(json.dumps(self.assessment, indent=2) + "\n", encoding="utf-8")

    def test_matching_fingerprint_and_valid_schema(self):
        create_fingerprint(self.path)
        record = inspect_assessment(self.path)
        self.assertEqual((record.fingerprint_status, record.schema_status), ("match", "valid"))
        self.assertFalse(record.has_problem)

    def test_legacy_without_fingerprint(self):
        record = inspect_assessment(self.path)
        self.assertEqual(record.fingerprint_status, "missing")
        self.assertEqual(record.schema_status, "valid")
        self.assertFalse(record.has_problem)

    def test_mismatch_detected_even_when_json_valid(self):
        create_fingerprint(self.path)
        self.assessment["findings"][0]["status"] = "warning"
        self.write_assessment()
        record = inspect_assessment(self.path)
        self.assertEqual(record.fingerprint_status, "mismatch")
        self.assertEqual(record.schema_status, "valid")
        self.assertTrue(record.has_problem)

    def test_invalid_fingerprint_visible(self):
        fingerprint_path(self.path).write_text("not-a-hash\n", encoding="ascii")
        record = inspect_assessment(self.path)
        self.assertEqual(record.fingerprint_status, "invalid_manifest")
        self.assertTrue(record.has_problem)

    def test_malformed_json_is_not_hidden(self):
        self.path.write_text("{ broken JSON!", encoding="utf-8")
        create_fingerprint(self.path)
        record = inspect_assessment(self.path)
        self.assertEqual(record.fingerprint_status, "match")
        self.assertEqual(record.schema_status, "invalid")
        self.assertTrue(record.has_problem)

    def test_missing_assessment_is_unreadable_and_invalid(self):
        self.path.unlink()
        record = inspect_assessment(self.path)
        self.assertEqual(record.fingerprint_status, "unreadable")
        self.assertEqual(record.schema_status, "invalid")

    def test_verification_does_not_change_json_or_fingerprint(self):
        create_fingerprint(self.path)
        before = self.path.read_bytes()
        hash_before = fingerprint_path(self.path).read_bytes()
        inspect_assessment(self.path)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(fingerprint_path(self.path).read_bytes(), hash_before)

    def test_list_includes_malformed_assessments(self):
        invalid = self.scans / "assessment-20261106T123456-87654321.json"
        invalid.write_text("not json", encoding="utf-8")
        records = list_verification_records(self.scans)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].source, invalid)
        self.assertEqual(records[0].schema_status, "invalid")

    def test_limit_on_listing(self):
        extra = self.scans / "assessment-20261106T123456-87654321.json"
        extra.write_bytes(self.path.read_bytes())
        self.assertEqual(len(list_verification_records(self.scans, limit=1)), 1)
        self.assertEqual(list_verification_records(self.scans, limit=0), [])

    def test_negative_limit_rejected(self):
        with self.assertRaises(ValueError):
            list_verification_records(self.scans, limit=-1)

    def test_export_record_is_independent_and_redacts_absolute_path(self):
        create_fingerprint(self.path)
        destination = export_verification_record(self.path, self.root / "reports")
        data = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(data["fingerprint"]["status"], "match")
        self.assertEqual(data["assessment_schema"]["status"], "valid")
        self.assertEqual(data["record_format"], "ser-local-verification-v1")
        self.assertEqual(data["assessment_filename"], self.path.name)
        self.assertNotIn(str(self.root), destination.read_text(encoding="utf-8"))
        self.assertIn("not digitally signed", data["limitations"].lower())

    def test_export_rechecks_after_modification(self):
        create_fingerprint(self.path)
        self.assessment["findings"][0]["status"] = "warning"
        self.write_assessment()
        destination = export_verification_record(self.path, self.root / "reports")
        data = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(data["fingerprint"]["status"], "mismatch")

    def test_exports_have_unique_filenames_and_preserve_source(self):
        before = self.path.read_bytes()
        a = export_verification_record(self.path, self.root / "reports")
        b = export_verification_record(self.path, self.root / "reports")
        self.assertNotEqual(a, b)
        self.assertTrue(a.exists() and b.exists())
        self.assertEqual(self.path.read_bytes(), before)

    def test_safe_demo_observes_match_then_mismatch_with_valid_json(self):
        before = self.path.read_bytes()
        result = run_safe_tamper_demo()
        self.assertEqual(result["before_fingerprint"], "match")
        self.assertEqual(result["after_fingerprint"], "mismatch")
        self.assertEqual(result["before_schema"], "valid")
        self.assertEqual(result["after_schema"], "valid")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.scans.glob("*.sha256")), [])


if __name__ == "__main__":
    unittest.main()
