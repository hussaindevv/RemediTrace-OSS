
"""Automated tests for assessment comparisons."""

import unittest

from security_evidence_reporter.comparison import compare_assessments
from security_evidence_reporter.validation import validate_assessment


class TestComparison(unittest.TestCase):

    def make_assessment(
        self,
        assessment_id,
        findings,
        timestamp="2026-11-04T09:00:00+00:00",
        hostname="test-computer",
        os_name="Linux",
    ):
        return {
            "schema_version": 1,
            "assessment_id": assessment_id,
            "created_at": timestamp,
            "system": {
                "hostname": hostname,
                "os": os_name,
                "release": "test",
                "architecture": "x86_64",
            },
            "findings": findings,
        }

    def make_finding(
        self,
        status,
        evidence=None,
        check_id="test.firewall",
    ):
        return {
            "check_id": check_id,
            "title": "Test firewall",
            "status": status,
            "summary": "Test finding",
            "evidence": evidence if evidence is not None else {},
            "recommendation": "Review configuration.",
        }

    def compare(self, before_findings, after_findings):
        before = self.make_assessment(
            "before",
            before_findings,
            timestamp="2026-11-04T09:00:00+00:00",
        )

        after = self.make_assessment(
            "after",
            after_findings,
            timestamp="2026-11-04T10:00:00+00:00",
        )

        return compare_assessments(before, after)["changes"]

    def test_status_changed(self):
        changes = self.compare(
            [self.make_finding("warning")],
            [self.make_finding("pass")],
        )

        self.assertEqual(
            changes[0]["change_type"], "status_changed"
        )

    def test_unchanged(self):
        finding = self.make_finding("pass")
        changes = self.compare([finding], [finding])

        self.assertEqual(
            changes[0]["change_type"], "unchanged"
        )

    def test_evidence_changed(self):
        changes = self.compare(
            [self.make_finding("pass", {"state": "old"})],
            [self.make_finding("pass", {"state": "new"})],
        )

        self.assertEqual(
            changes[0]["change_type"], "evidence_changed"
        )

    def test_finding_added(self):
        changes = self.compare(
            [],
            [self.make_finding("pass")],
        )

        self.assertEqual(changes[0]["change_type"], "added")

    def test_finding_removed(self):
        changes = self.compare(
            [self.make_finding("warning")],
            [],
        )

        self.assertEqual(changes[0]["change_type"], "removed")

    def test_different_hostnames_rejected(self):
        before = self.make_assessment(
            "before", [], hostname="computer-a"
        )

        after = self.make_assessment(
            "after", [],
            timestamp="2026-11-04T10:00:00+00:00",
            hostname="computer-b",
        )

        with self.assertRaises(ValueError):
            compare_assessments(before, after)

    def test_different_operating_systems_rejected(self):
        before = self.make_assessment(
            "before", [], os_name="Linux"
        )

        after = self.make_assessment(
            "after", [],
            timestamp="2026-11-04T10:00:00+00:00",
            os_name="Windows",
        )

        with self.assertRaises(ValueError):
            compare_assessments(before, after)

    def test_correct_timestamp_order(self):
        changes = self.compare(
            [self.make_finding("warning")],
            [self.make_finding("pass")],
        )

        self.assertEqual(
            changes[0]["change_type"], "status_changed"
        )

    def test_reversed_timestamps_rejected(self):
        before = self.make_assessment(
            "before", [],
            timestamp="2026-11-04T11:00:00+00:00",
        )

        after = self.make_assessment(
            "after", [],
            timestamp="2026-11-04T09:00:00+00:00",
        )

        with self.assertRaises(ValueError):
            compare_assessments(before, after)

    def test_equal_timestamps_rejected(self):
        before = self.make_assessment("before", [])
        after = self.make_assessment("after", [])

        with self.assertRaises(ValueError):
            compare_assessments(before, after)

    def test_duplicate_check_ids_rejected(self):
        finding = self.make_finding("pass")

        assessment = self.make_assessment(
            "test", [finding, finding.copy()]
        )

        with self.assertRaises(ValueError):
            validate_assessment(assessment)

    def test_invalid_status_rejected(self):
        assessment = self.make_assessment(
            "test",
            [self.make_finding("hacked")],
        )

        with self.assertRaises(ValueError):
            validate_assessment(assessment)


if __name__ == "__main__":
    unittest.main()
