"""Tests for readable historical policy results."""

import unittest
from types import SimpleNamespace

from security_evidence_reporter.gui import (
    parse_gui_policy_set,
    policy_result_rows,
)


class PolicyResultTableTests(unittest.TestCase):

    def make_rows(self, before, after):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing"
        )
        changes = [
            SimpleNamespace(
                policy_id=rules[0].policy_id,
                before_status=before,
                after_status=after,
            )
        ]
        return policy_result_rows(rules, changes)

    def test_successful_observation(self):
        row = self.make_rows("pass", "pass")[0]
        self.assertEqual(row[0], "SELinux mode")
        self.assertEqual(row[1:3], ("PASS", "PASS"))
        self.assertIn("Matched", row[3])

    def test_new_rule_match(self):
        row = self.make_rows("fail", "pass")[0]
        self.assertIn("Now matches", row[3])

    def test_rule_no_longer_matches(self):
        row = self.make_rows("pass", "fail")[0]
        self.assertIn("No longer", row[3])

    def test_unavailable_evidence_is_not_success(self):
        row = self.make_rows(
            "pass", "not_evaluated"
        )[0]
        self.assertEqual(row[2], "NOT_EVALUATED")
        self.assertIn("insufficient", row[3])

    def test_mismatched_policy_results_rejected(self):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing"
        )
        with self.assertRaises(ValueError):
            policy_result_rows(
                rules,
                [SimpleNamespace(
                    policy_id="wrong_policy",
                    before_status="pass",
                    after_status="pass",
                )],
            )


if __name__ == "__main__":
    unittest.main()
