"""All tests are offline and do not inspect or modify the host firewall."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.firewall import check_firewalld
from security_evidence_reporter.models import Status


class FirewalldTests(unittest.TestCase):
    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_active_is_pass_with_limited_claim(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "active\n", "")
        finding = check_firewalld("Linux")
        self.assertEqual(finding.status, Status.PASS)
        self.assertIn("not yet verified", finding.summary)

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_inactive_is_warning_not_global_firewall_failure(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 3, "inactive\n", ""),
            subprocess.CompletedProcess([], 0, "loaded\n", ""),
        ]
        finding = check_firewalld("Linux")
        self.assertEqual(finding.status, Status.WARNING)

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_unsupported_service_state_is_unknown(self, run):
        run.return_value = subprocess.CompletedProcess([], 4, "unknown\n", "")
        self.assertEqual(check_firewalld("Linux").status, Status.UNKNOWN)

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_timeout_is_unknown(self, run):
        run.side_effect = subprocess.TimeoutExpired("systemctl", 5)
        self.assertEqual(check_firewalld("Linux").status, Status.UNKNOWN)

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_windows_is_not_applicable_and_does_not_run_command(self, run):
        self.assertEqual(check_firewalld("Windows").status, Status.NOT_APPLICABLE)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
