"""Tests for conservative before/after classification and PDF export."""

import copy
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.comparison_summary import (
    build_comparison_summary,
    classify_change,
)
from security_evidence_reporter.comparison_report import generate_comparison_pdf


def assessment(assessment_id, timestamp, status="warning", evidence=None):
    return {
        "schema_version": 1,
        "assessment_id": assessment_id,
        "created_at": timestamp,
        "system": {
            "hostname": "test-machine",
            "os": "Linux",
            "release": "test",
            "architecture": "x86_64",
        },
        "findings": [{
            "check_id": "linux.firewall.state",
            "title": "Firewall test",
            "status": status,
            "summary": "Test firewall observation",
            "evidence": evidence if evidence is not None else {"state": status},
            "recommendation": "Review the firewall settings.",
        }],
    }


BEFORE_TIME = "2026-11-04T08:00:00+00:00"
AFTER_TIME = "2026-11-04T09:00:00+00:00"


class TestComparisonSummary(unittest.TestCase):
    def setUp(self):
        self.before = assessment("test-before", BEFORE_TIME)
        self.after = assessment("test-after", AFTER_TIME, "pass")

    def test_warning_to_pass_is_improved(self):
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["improved"], 1)
        self.assertEqual(result["changes"][0]["label"], "IMPROVED")

    def test_pass_to_fail_is_regressed(self):
        self.before["findings"][0]["status"] = "pass"
        self.after["findings"][0]["status"] = "fail"
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["regressed"], 1)

    def test_evidence_only_change_is_separate(self):
        self.after["findings"][0]["status"] = "warning"
        self.after["findings"][0]["evidence"] = {"state": "changed"}
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["evidence_changed"], 1)
        self.assertEqual(result["counts"]["improved"], 0)

    def test_unknown_to_pass_is_not_called_improvement(self):
        self.before["findings"][0]["status"] = "unknown"
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["changed"], 1)
        self.assertEqual(result["counts"]["improved"], 0)

    def test_added_and_removed_checks(self):
        self.before["findings"] = []
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["added"], 1)
        result = build_comparison_summary(self.after, {
            **self.before, "assessment_id": "test-later", "created_at": "2026-11-04T10:00:00+00:00"
        })
        self.assertEqual(result["counts"]["removed"], 1)

    def test_cross_host_rejected(self):
        self.after["system"]["hostname"] = "other-host"
        with self.assertRaises(ValueError):
            build_comparison_summary(self.before, self.after)

    def test_wrong_chronology_rejected(self):
        self.before["created_at"] = "2026-11-04T10:00:00+00:00"
        with self.assertRaises(ValueError):
            build_comparison_summary(self.before, self.after)

    def test_same_assessment_rejected(self):
        self.after["assessment_id"] = self.before["assessment_id"]
        with self.assertRaises(ValueError):
            build_comparison_summary(self.before, self.after)

    def test_summary_does_not_mutate_input(self):
        b = copy.deepcopy(self.before)
        a = copy.deepcopy(self.after)
        build_comparison_summary(self.before, self.after)
        self.assertEqual(self.before, b)
        self.assertEqual(self.after, a)

    def test_pdf_has_header(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "comparison.pdf"
            output = generate_comparison_pdf(self.before, self.after, path)
            self.assertEqual(output, path)
            self.assertTrue(path.exists())
            self.assertGreater(path.stat().st_size, 100)
            self.assertEqual(path.read_bytes()[:5], b"%PDF-")


if __name__ == "__main__":
    unittest.main()
