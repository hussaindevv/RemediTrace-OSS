"""Disposable synthetic tests for historical policy comparison."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.fact_policy import (
    PolicyRule,
)
from security_evidence_reporter.integrity import (
    fingerprint_path,
)
from security_evidence_reporter.scanner_fact_bridge import (
    FACT_IDS,
)
from security_evidence_reporter.verified_policy_timeline import (
    compare_saved_policy_timeline,
)
from tests.test_scanner_fact_bridge import example


class VerifiedPolicyTimelineTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        root = Path(temp.name)
        self.before_path = root / "before.json"
        self.after_path = root / "after.json"

        self.before = example()
        self.after = copy.deepcopy(self.before)

        self.after["assessment_id"] = (
            "00000000-0000-4000-8000-000000000002"
        )
        self.after["created_at"] = (
            "2026-11-19T11:00:00+00:00"
        )

        self.rule = PolicyRule(
            policy_id="example.disk.device_count",
            version="1.0.0",
            check_id="linux.disk.luks_presence",
            fact_id=FACT_IDS["linux.disk.luks_presence"],
            scope="limited_legacy_scan",
            expected_value=2,
        )

        self.save()

    def write_report(self, path, report):
        raw = json.dumps(
            report,
            sort_keys=True,
        ).encode("utf-8")

        path.write_bytes(raw)
        fingerprint_path(path).write_text(
            hashlib.sha256(raw).hexdigest(),
            encoding="ascii",
        )

    def save(self):
        self.write_report(self.before_path, self.before)
        self.write_report(self.after_path, self.after)

    def compare(self, rules=None):
        return compare_saved_policy_timeline(
            self.before_path,
            self.after_path,
            [self.rule] if rules is None else rules,
        )

    def change_after_count(self, value):
        self.after["findings"][1]["evidence"] = {
            "luks_device_count": value,
        }
        self.save()

    def test_identical_facts_same_rule_result(self):
        result = self.compare()

        self.assertFalse(
            result.policy_changes[0].result_changed
        )

    def test_fact_change_detected(self):
        self.change_after_count("3")

        result = self.compare()

        matching = [
            change
            for change in result.fact_changes
            if change.fact_id == "luks_device_count"
        ]

        self.assertEqual(
            matching[0].change_type,
            "value_changed",
        )

    def test_policy_result_changes(self):
        self.change_after_count("3")

        result = self.compare()
        change = result.policy_changes[0]

        self.assertEqual(change.before_status, "pass")
        self.assertEqual(change.after_status, "fail")
        self.assertTrue(change.result_changed)

    def test_missing_fact_not_evaluated(self):
        self.after["findings"][1]["evidence"] = {}
        self.save()

        result = self.compare()

        self.assertEqual(
            result.policy_changes[0].after_status,
            "not_evaluated",
        )

    def test_missing_before_fingerprint_rejected(self):
        fingerprint_path(self.before_path).unlink()

        with self.assertRaises(ValueError):
            self.compare()

    def test_missing_after_fingerprint_rejected(self):
        fingerprint_path(self.after_path).unlink()

        with self.assertRaises(ValueError):
            self.compare()

    def test_tampered_before_rejected(self):
        with self.before_path.open("ab") as file:
            file.write(b" ")

        with self.assertRaises(ValueError):
            self.compare()

    def test_tampered_after_rejected(self):
        with self.after_path.open("ab") as file:
            file.write(b" ")

        with self.assertRaises(ValueError):
            self.compare()

    def test_malformed_fingerprint_rejected(self):
        fingerprint_path(self.after_path).write_text(
            "not-a-valid-fingerprint",
            encoding="ascii",
        )

        with self.assertRaises(ValueError):
            self.compare()

    def test_mismatched_hostname_rejected(self):
        self.after["system"]["hostname"] = "another-host"
        self.save()

        with self.assertRaises(ValueError):
            self.compare()

    def test_mismatched_os_rejected(self):
        self.after["system"]["os"] = "Windows"
        self.save()

        with self.assertRaises(ValueError):
            self.compare()

    def test_reversed_timestamps_rejected(self):
        self.after["created_at"] = (
            "2026-11-19T09:00:00+00:00"
        )
        self.save()

        with self.assertRaises(ValueError):
            self.compare()

    def test_equal_timestamps_rejected(self):
        self.after["created_at"] = (
            self.before["created_at"]
        )
        self.save()

        with self.assertRaises(ValueError):
            self.compare()

    def test_empty_policy_pack_allowed(self):
        result = self.compare([])

        self.assertEqual(result.policy_changes, ())
        self.assertEqual(len(result.fact_changes), 6)

    def test_never_runs_live_scanner(self):
        with patch(
            "security_evidence_reporter."
            "assessment.create_assessment"
        ) as scanner:
            self.compare()

        scanner.assert_not_called()

    def test_evidence_files_unchanged(self):
        paths = (
            self.before_path,
            self.after_path,
            fingerprint_path(self.before_path),
            fingerprint_path(self.after_path),
        )

        original = {
            path: path.read_bytes()
            for path in paths
        }

        self.compare()

        for path, contents in original.items():
            self.assertEqual(path.read_bytes(), contents)

    def test_policy_version_preserved(self):
        result = self.compare()

        self.assertEqual(
            result.policy_changes[0].version,
            "1.0.0",
        )

    def test_no_security_improvement_claim(self):
        self.change_after_count("3")

        result = self.compare()

        self.assertEqual(
            result.authenticity,
            "not_verified",
        )
        self.assertEqual(
            result.identity_check,
            "legacy_hostname_os_and_time",
        )
        self.assertFalse(
            hasattr(
                result.policy_changes[0],
                "security_improved",
            )
        )


if __name__ == "__main__":
    unittest.main()
