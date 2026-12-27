"""Unit tests for the read-only SELinux runtime mode check."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.selinux import check_selinux
from security_evidence_reporter.models import Status


class TestSELinux(unittest.TestCase):
    def test_enforcing_is_pass(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run:
            run.return_value = subprocess.CompletedProcess(["getenforce"], 0, "Enforcing\n", "")
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(finding.evidence["mode"], "enforcing")
        self.assertEqual(finding.evidence["source"], "getenforce")
        run.assert_called_once_with(
            ["getenforce"], timeout=5
        )

    def test_permissive_is_warning(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run:
            run.return_value = subprocess.CompletedProcess(["getenforce"], 0, "Permissive\n", "")
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertEqual(finding.evidence["mode"], "permissive")

    def test_disabled_is_warning(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run:
            run.return_value = subprocess.CompletedProcess(["getenforce"], 0, "Disabled\n", "")
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertEqual(finding.evidence["mode"], "disabled")

    def test_other_os_is_not_applicable_without_running_command(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run:
            finding = check_selinux("Windows")
        self.assertEqual(finding.status, Status.NOT_APPLICABLE)
        run.assert_not_called()

    def test_missing_command_falls_back_to_enforcing_sysfs(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded", side_effect=FileNotFoundError), \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            path.read_text.return_value = "1\n"
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(finding.evidence["source"], "selinuxfs")

    def test_missing_command_falls_back_to_permissive_sysfs(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded", side_effect=FileNotFoundError), \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            path.read_text.return_value = "0\n"
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertEqual(finding.evidence["mode"], "permissive")

    def test_missing_command_and_sysfs_is_unknown_not_disabled(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded", side_effect=FileNotFoundError), \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            path.read_text.side_effect = FileNotFoundError
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertNotIn("mode", finding.evidence)

    def test_nonzero_command_falls_back_to_sysfs(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run, \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            run.return_value = subprocess.CompletedProcess(["getenforce"], 1, "", "error")
            path.read_text.return_value = "1"
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(finding.evidence["command_returncode"], "1")

    def test_unexpected_getenforce_output_is_not_trusted(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded") as run, \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            run.return_value = subprocess.CompletedProcess(["getenforce"], 0, "garbled", "")
            path.read_text.side_effect = PermissionError
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_timeout_without_sysfs_is_unknown(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded",
                   side_effect=subprocess.TimeoutExpired(["getenforce"], 5)), \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            path.read_text.side_effect = PermissionError
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["command_error"], "TimeoutExpired")

    def test_unexpected_sysfs_contents_is_unknown(self):
        with patch("security_evidence_reporter.checks.selinux.run_bounded", side_effect=FileNotFoundError), \
             patch("security_evidence_reporter.checks.selinux.SELINUX_ENFORCE_PATH") as path:
            path.read_text.return_value = "maybe"
            finding = check_selinux("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
