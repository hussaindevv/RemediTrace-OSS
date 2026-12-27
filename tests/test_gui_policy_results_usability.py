"""Session 24O policy results usability tests."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from security_evidence_reporter.gui import (
    SecurityDashboard,
    format_policy_results_copy,
)


class PolicyResultsUsabilityTests(unittest.TestCase):

    def test_copy_contains_policy_outcomes(self):
        result = format_policy_results_copy([
            ("SELinux mode", "FAIL", "PASS", "Now matches expectation")
        ])
        self.assertIn("SELinux mode: FAIL -> PASS", result)
        self.assertIn("Now matches expectation", result)

    def test_copy_includes_security_limits(self):
        result = format_policy_results_copy([
            ("SELinux mode", "PASS", "PASS", "Matched both times")
        ])
        self.assertIn("do not establish remediation", result)
        self.assertIn("not origin authentication", result)
        self.assertIn("not cryptographically verified", result)

    def test_empty_results_refused(self):
        with self.assertRaises(ValueError):
            format_policy_results_copy([])

    def test_clipboard_copy_is_explicit(self):
        view = SimpleNamespace(
            _policy_summary_rows=[
                ("SELinux mode", "PASS", "PASS", "Matched both times")
            ],
            policy_results_hint=SimpleNamespace(setText=MagicMock()),
        )

        with patch(
            "security_evidence_reporter.gui.QApplication.clipboard"
        ) as clipboard:
            SecurityDashboard.copy_policy_result_summary(view)

        clipboard.return_value.setText.assert_called_once()
        copied = clipboard.return_value.setText.call_args.args[0]
        self.assertIn("SELinux mode", copied)
        self.assertNotIn("/home/", copied)

    def test_empty_view_does_not_copy(self):
        view = SimpleNamespace(
            _policy_summary_rows=(),
            policy_results_hint=SimpleNamespace(setText=MagicMock()),
        )

        with patch(
            "security_evidence_reporter.gui.QApplication.clipboard"
        ) as clipboard:
            SecurityDashboard.copy_policy_result_summary(view)

        clipboard.assert_not_called()


if __name__ == "__main__":
    unittest.main()
