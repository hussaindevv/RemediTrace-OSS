"""History selection uses disposable fictional snapshots only."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.history import list_saved_assessments
from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.verified_loader import load_verified

SAMPLE = {
    "schema_version": 1, "assessment_id": "fictional-1",
    "created_at": "2026-11-26T10:00:00+00:00",
    "system": {"os": "Linux", "hostname": "fictional"}, "findings": [],
}
RAW = (json.dumps(SAMPLE) + "\n").encode()


class HistoryFingerprintSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.a = self.root / "current"
        self.b = self.root / "legacy"
        self.c = self.root / "other"
        for folder in (self.a, self.b, self.c):
            folder.mkdir()

    def put(self, folder, name="assessment-20261126.json", raw=RAW, matched=False):
        path = folder / name
        path.write_bytes(raw)
        if matched:
            create_fingerprint(path)
        return path

    def paths(self, limit=100):
        entries, skipped = list_saved_assessments((self.a, self.b, self.c), limit=limit)
        return [entry.path for entry in entries], skipped

    def test_match_over_missing(self):
        missing = self.put(self.a)
        matched = self.put(self.b, matched=True)
        self.assertEqual(self.paths(), ([matched], 0))
        self.assertEqual(load_verified(missing).fingerprint_status, "missing")
        self.assertEqual(load_verified(matched).fingerprint_status, "match")

    def test_earlier_match_retained(self):
        matched = self.put(self.a, matched=True)
        self.put(self.b)
        self.assertEqual(self.paths(), ([matched], 0))

    def test_equal_matches_keep_stable_priority(self):
        first = self.put(self.a, matched=True)
        self.put(self.b, matched=True)
        self.assertEqual(self.paths(), ([first], 0))

    def test_equal_missing_keep_stable_priority(self):
        first = self.put(self.a)
        self.put(self.b)
        self.assertEqual(self.paths(), ([first], 0))

    def test_different_bytes_same_id_retained(self):
        first = self.put(self.a)
        second = self.put(self.b, raw=RAW + b"\n", matched=True)
        self.assertEqual(self.paths(), ([first, second], 0))

    def test_invalid_fingerprint_rejected(self):
        bad = self.put(self.a, matched=True)
        bad.write_bytes(RAW + b"\n")
        good = self.put(self.b)
        self.assertEqual(self.paths(), ([good], 1))
        self.assertEqual(load_verified(good).fingerprint_status, "missing")

    def test_same_folder_duplicates_preserved(self):
        first = self.put(self.a, "assessment-z.json")
        second = self.put(self.a, "assessment-y.json", matched=True)
        self.assertEqual(self.paths(), ([first, second], 0))

    def test_ambiguous_cross_folder_duplicates_preserved(self):
        first = self.put(self.a, "assessment-z.json")
        second = self.put(self.a, "assessment-y.json", matched=True)
        third = self.put(self.b, "assessment-x.json", matched=True)
        self.assertEqual(self.paths(), ([first, second, third], 0))

    def test_late_match_considered_before_limit(self):
        self.put(self.a, "assessment-z.json")
        matched = self.put(self.b, "assessment-a.json", matched=True)
        self.assertEqual(self.paths(limit=1), ([matched], 0))

    def test_selected_rows_sorted_by_actual_filename(self):
        self.put(self.a, "assessment-z.json")
        matched = self.put(self.b, "assessment-a.json", matched=True)
        other = self.put(self.c, "assessment-m.json", raw=RAW + b"\n")
        self.assertEqual(self.paths(), ([other, matched], 0))
        self.assertEqual(self.paths(limit=1), ([other], 0))

    def test_zero_limit_never_loads(self):
        self.put(self.a)
        self.put(self.b)
        with patch("security_evidence_reporter.history.load_verified", side_effect=AssertionError):
            self.assertEqual(self.paths(limit=0), ([], 0))

    def test_no_file_mutations(self):
        self.put(self.a)
        self.put(self.b, matched=True)
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.glob("*/*")}
        self.paths()
        after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.glob("*/*")}
        self.assertEqual(before, after)

    def test_single_folder_retains_early_limit(self):
        first = self.put(self.a, "assessment-z.json")
        self.put(self.a, "assessment-a.json", raw=b"invalid")
        entries, skipped = list_saved_assessments(self.a, limit=1)
        self.assertEqual([entry.path for entry in entries], [first])
        self.assertEqual(skipped, 0)

    def test_multi_folder_counts_rejections_beyond_limit(self):
        first = self.put(self.a, "assessment-z.json", matched=True)
        self.put(self.b, "assessment-a.json", raw=b"invalid")
        self.assertEqual(self.paths(limit=1), ([first], 1))


if __name__ == "__main__":
    unittest.main()
