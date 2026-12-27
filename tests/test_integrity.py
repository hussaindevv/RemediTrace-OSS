"""Integrity fingerprints: creation, mutation detection, and safe failures."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.integrity import (
    create_fingerprint, fingerprint_path, sha256_file, verify_fingerprint,
)
from security_evidence_reporter.storage import save_assessment


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.assessment = self.folder / "assessment-test.json"
        self.assessment.write_bytes(b'{"findings": [], "status": "pass"}\n')

    def test_sha256_matches_standard_library(self):
        expected = hashlib.sha256(self.assessment.read_bytes()).hexdigest()
        self.assertEqual(sha256_file(self.assessment), expected)

    def test_fingerprint_is_adjacent(self):
        self.assertEqual(
            fingerprint_path(self.assessment),
            self.folder / "assessment-test.json.sha256",
        )

    def test_missing_fingerprint_is_distinct(self):
        self.assertEqual(verify_fingerprint(self.assessment).status, "missing")

    def test_create_and_verify_success(self):
        path = create_fingerprint(self.assessment)
        self.assertTrue(path.is_file())
        self.assertEqual(verify_fingerprint(self.assessment).status, "match")

    def test_manifest_is_plain_hex(self):
        path = create_fingerprint(self.assessment)
        self.assertEqual(path.read_text().strip(), sha256_file(self.assessment))

    def test_refuses_overwrite(self):
        path = create_fingerprint(self.assessment)
        with self.assertRaises(FileExistsError):
            create_fingerprint(self.assessment)
        self.assertEqual(path.read_text().strip(), sha256_file(self.assessment))

    def test_change_in_status_is_detected(self):
        create_fingerprint(self.assessment)
        self.assessment.write_text('{"findings": [], "status": "fail"}\n')
        self.assertEqual(verify_fingerprint(self.assessment).status, "mismatch")

    def test_whitespace_change_is_detected(self):
        create_fingerprint(self.assessment)
        with self.assessment.open("ab") as output:
            output.write(b" ")
        self.assertEqual(verify_fingerprint(self.assessment).status, "mismatch")

    def test_invalid_manifest_is_not_accepted(self):
        fingerprint_path(self.assessment).write_text("not a hash\n")
        self.assertEqual(verify_fingerprint(self.assessment).status, "invalid_manifest")

    def test_manifest_with_extra_data_is_rejected(self):
        fingerprint_path(self.assessment).write_text("0" * 64 + "\nmore")
        self.assertEqual(verify_fingerprint(self.assessment).status, "invalid_manifest")

    def test_unreadable_assessment_path(self):
        result = verify_fingerprint(self.folder / "not-existing.json")
        self.assertEqual(result.status, "unreadable")

    def test_refuses_non_json_files(self):
        with self.assertRaises(ValueError):
            create_fingerprint(self.folder / "other.txt")

    def test_saved_assessments_get_fingerprint_automatically(self):
        sample = {
            "schema_version": 1,
            "assessment_id": "example-12345678",
            "created_at": "2026-11-05T10:00:00+00:00",
            "system": {"os": "Linux", "hostname": "test"},
            "findings": [{"check_id": "example", "status": "unknown", "evidence": {}}],
        }
        path = save_assessment(sample, self.folder / "assessments")
        self.assertEqual(verify_fingerprint(path).status, "match")
        self.assertTrue(fingerprint_path(path).is_file())
        self.assertEqual(json.loads(path.read_text()), sample)

    def test_manifest_change_is_detected(self):
        path = create_fingerprint(self.assessment)
        path.write_text("0" * 64 + "\n")
        if sha256_file(self.assessment) != "0" * 64:
            self.assertEqual(verify_fingerprint(self.assessment).status, "mismatch")

    def test_no_alteration_to_legacy_json(self):
        before = self.assessment.read_bytes()
        self.assertEqual(verify_fingerprint(self.assessment).status, "missing")
        self.assertEqual(self.assessment.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
