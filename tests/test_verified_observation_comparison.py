"""Regression tests using only disposable synthetic assessments."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.integrity import fingerprint_path
from security_evidence_reporter.verified_observation_comparison import (
    compare_saved_assessment_observations,
)


BEFORE_TIME = "2026-11-07T10:00:00+00:00"
AFTER_TIME = "2026-11-07T11:00:00+00:00"


class VerifiedObservationComparisonTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def save(self, name, timestamp, count=1, hostname="test-host"):
        evidence = (
            {"luks_device_count": str(count)}
            if count is not None else {}
        )

        data = {
            "schema_version": 1,
            "assessment_id": name,
            "created_at": timestamp,
            "system": {
                "hostname": hostname,
                "os": "Linux",
                "release": "test",
                "architecture": "x86_64",
            },
            "findings": [{
                "check_id": "linux.disk.luks_presence",
                "title": "Synthetic LUKS test",
                "status": "unknown",
                "summary": "Synthetic test data only",
                "evidence": evidence,
                "recommendation": "None",
            }],
        }

        path = self.root / f"{name}.json"
        raw = json.dumps(data, sort_keys=True).encode("utf-8")

        path.write_bytes(raw)
        fingerprint_path(path).write_text(
            hashlib.sha256(raw).hexdigest(),
            encoding="ascii",
        )

        return path

    def pair(self, before_count=1, after_count=2):
        return (
            self.save("before", BEFORE_TIME, before_count),
            self.save("after", AFTER_TIME, after_count),
        )

    def test_detects_fact_change(self):
        before, after = self.pair()
        result = compare_saved_assessment_observations(before, after)

        self.assertEqual(result["change_counts"]["changed"], 1)
        self.assertEqual(
            result["observation_changes"][0]["before_value"], 1
        )
        self.assertEqual(
            result["observation_changes"][0]["after_value"], 2
        )

    def test_reports_matching_fingerprints(self):
        before, after = self.pair()
        result = compare_saved_assessment_observations(before, after)

        self.assertEqual(
            result["fingerprint_status"],
            {"before": "match", "after": "match"},
        )

    def test_rejects_missing_before_fingerprint(self):
        before, after = self.pair()
        fingerprint_path(before).unlink()

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_rejects_missing_after_fingerprint(self):
        before, after = self.pair()
        fingerprint_path(after).unlink()

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_rejects_empty_fingerprint(self):
        before, after = self.pair()
        fingerprint_path(before).write_bytes(b"")

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_rejects_mismatched_fingerprint(self):
        before, after = self.pair()
        fingerprint_path(after).write_text(
            "0" * 64,
            encoding="ascii",
        )

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_rejects_different_host(self):
        before = self.save("before", BEFORE_TIME)
        after = self.save(
            "after", AFTER_TIME, hostname="another-host"
        )

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_rejects_wrong_time_order(self):
        before = self.save("before", AFTER_TIME)
        after = self.save("after", BEFORE_TIME)

        with self.assertRaises(ValueError):
            compare_saved_assessment_observations(before, after)

    def test_original_evidence_is_preserved(self):
        before, after = self.pair()
        files = [
            before, after,
            fingerprint_path(before),
            fingerprint_path(after),
        ]
        originals = {p: p.read_bytes() for p in files}

        compare_saved_assessment_observations(before, after)

        for path, original in originals.items():
            self.assertEqual(path.read_bytes(), original)

    def test_added_observation_is_counted(self):
        before, after = self.pair(
            before_count=None,
            after_count=1,
        )
        result = compare_saved_assessment_observations(before, after)

        self.assertEqual(result["change_counts"]["added"], 1)
        self.assertEqual(result["change_counts"]["changed"], 0)


if __name__ == "__main__":
    unittest.main()
