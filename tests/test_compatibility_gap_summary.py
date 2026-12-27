"""Real-Debian-inspired compatibility gap regression tests."""

import copy
import unittest

from security_evidence_reporter.compatibility_compare import (
    compare_reports,
    format_comparison,
)

from tests.test_compatibility_compare import fixtures


class GapSummaryTests(unittest.TestCase):

    def test_distinct_missing_commands(self):
        fedora, debian = fixtures()
        result = compare_reports(fedora, debian)

        self.assertEqual(
            result["external_distinct_missing_commands"],
            ["firewall-cmd", "getenforce", "sshd"],
        )

    def test_missing_observation_count(self):
        fedora, debian = fixtures()
        result = compare_reports(fedora, debian)

        self.assertEqual(
            result["external_missing_observations"],
            4,
        )

    def test_affected_check_count(self):
        fedora, debian = fixtures()
        result = compare_reports(fedora, debian)

        self.assertEqual(
            len(result["external_checks_requiring_review"]),
            4,
        )

    def test_all_visible_has_no_gaps(self):
        fedora, _ = fixtures()
        result = compare_reports(fedora, fedora)

        self.assertEqual(
            result["external_missing_observations"],
            0,
        )
        self.assertEqual(
            result["external_distinct_missing_commands"],
            [],
        )
        self.assertEqual(
            result["external_checks_requiring_review"],
            [],
        )

    def test_output_explains_counts(self):
        fedora, debian = fixtures()
        result = compare_reports(fedora, debian)

        output = format_comparison(result)

        self.assertIn(
            "Missing dependency observations: 4",
            output,
        )
        self.assertIn(
            "Distinct missing commands: "
            "firewall-cmd, getenforce, sshd",
            output,
        )
        self.assertIn(
            "Checks needing portability review: 4",
            output,
        )

    def test_no_security_or_support_claim(self):
        fedora, debian = fixtures()
        result = compare_reports(fedora, debian)

        self.assertEqual(
            result["compatibility_status"],
            "not_evaluated",
        )
        self.assertEqual(
            result["security_assessment"],
            "not_performed",
        )

    def test_source_reports_remain_unchanged(self):
        fedora, debian = fixtures()
        original_fedora = copy.deepcopy(fedora)
        original_debian = copy.deepcopy(debian)

        compare_reports(fedora, debian)

        self.assertEqual(fedora, original_fedora)
        self.assertEqual(debian, original_debian)


if __name__ == "__main__":
    unittest.main()
