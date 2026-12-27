"""Regression coverage for conservative comparison identity and evidence types."""
import copy
import unittest

from security_evidence_reporter.comparison import compare_assessments
from security_evidence_reporter.comparison_summary import build_comparison_summary


class ComparisonIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.before = {"schema_version": 1, "assessment_id": "before",
                       "created_at": "2026-11-26T10:00:00+00:00",
                       "system": {"hostname": "fixture", "os": "Linux", "architecture": "x86_64"},
                       "findings": [{"check_id": "test.check", "status": "pass", "evidence": {"v": True}}]}
        self.after = copy.deepcopy(self.before)
        self.after.update(assessment_id="after", created_at="2026-11-26T11:00:00+00:00")

    def change(self):
        return compare_assessments(self.before, self.after)["changes"][0]["change_type"]

    def values(self, a, b):
        self.before["findings"][0]["evidence"] = a
        self.after["findings"][0]["evidence"] = b
        return self.change()

    def test_same_assessment_id_core(self):
        self.after["assessment_id"] = "before"
        with self.assertRaisesRegex(ValueError, "different assessments"):
            compare_assessments(self.before, self.after)

    def test_architecture_mismatch_core(self):
        self.after["system"]["architecture"] = "aarch64"
        with self.assertRaisesRegex(ValueError, "architecture"):
            compare_assessments(self.before, self.after)

    def test_architecture_mismatch_summary(self):
        self.after["system"]["architecture"] = "aarch64"
        with self.assertRaisesRegex(ValueError, "architecture"):
            build_comparison_summary(self.before, self.after)

    def test_missing_legacy_architecture(self):
        del self.before["system"]["architecture"]
        self.assertEqual(self.change(), "unchanged")

    def test_blank_legacy_architecture(self):
        self.after["system"]["architecture"] = ""
        self.assertEqual(self.change(), "unchanged")

    def test_kernel_upgrade_allowed(self):
        self.before["system"]["release"] = "old"
        self.after["system"]["release"] = "new"
        self.assertEqual(self.change(), "unchanged")

    def test_boolean_integer(self):
        self.assertEqual(self.values({"v": True}, {"v": 1}), "evidence_changed")

    def test_nested_boolean_integer(self):
        self.assertEqual(self.values({"v": [{"x": False}]}, {"v": [{"x": 0}]}), "evidence_changed")

    def test_integer_float(self):
        self.assertEqual(self.values({"v": 1}, {"v": 1.0}), "evidence_changed")

    def test_dict_order_irrelevant(self):
        self.assertEqual(self.values({"a": 1, "b": True}, {"b": True, "a": 1}), "unchanged")

    def test_array_order_matters(self):
        self.assertEqual(self.values({"v": [1, 2]}, {"v": [2, 1]}), "evidence_changed")

    def test_summary_reports_type_change(self):
        self.after["findings"][0]["evidence"]["v"] = 1
        result = build_comparison_summary(self.before, self.after)
        self.assertEqual(result["counts"]["evidence_changed"], 1)
        self.assertEqual(result["counts"]["improved"], 0)

    def test_duplicate_check_ids_still_refused(self):
        self.after["findings"].append(copy.deepcopy(self.after["findings"][0]))
        with self.assertRaisesRegex(ValueError, "Duplicate check ID"):
            compare_assessments(self.before, self.after)

    def test_status_change_retains_precedence(self):
        self.after["findings"][0].update(status="warning", evidence={"v": 1})
        self.assertEqual(self.change(), "status_changed")

    def test_inputs_unchanged(self):
        originals = copy.deepcopy((self.before, self.after))
        build_comparison_summary(self.before, self.after)
        self.assertEqual((self.before, self.after), originals)
