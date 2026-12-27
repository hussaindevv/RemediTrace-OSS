import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.ssh import check_ssh
from security_evidence_reporter.models import Status


class TestSSH(unittest.TestCase):

    @patch("security_evidence_reporter.checks.ssh.run_bounded")
    @patch(
        "security_evidence_reporter.checks.ssh."
        "_known_sshd_binary_present",
        return_value=False,
    )
    @patch(
        "security_evidence_reporter.checks.ssh.shutil.which",
        return_value=None,
    )
    def test_not_installed(
        self, mock_which, mock_known, mock_run
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            [], 4, "not-found\n", ""
        )

        finding = check_ssh("Linux")

        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(
            finding.evidence["sshd_binary_visibility"],
            "not_confirmed",
        )
        self.assertEqual(mock_run.call_count, 4)

    @patch("security_evidence_reporter.checks.ssh.run_bounded")
    @patch("security_evidence_reporter.checks.ssh.shutil.which")
    def test_inactive(self, mock_which, mock_run):
        mock_which.return_value = "/usr/bin/sshd"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="LoadState=loaded\nActiveState=inactive\nSubState=dead\n", stderr=""
        )

        finding = check_ssh("Linux")

        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(
            finding.evidence["service_state"],
            "inactive"
        )

    @patch("security_evidence_reporter.checks.ssh.run_bounded")
    @patch("security_evidence_reporter.checks.ssh.shutil.which")
    def test_active(self, mock_which, mock_run):
        mock_which.return_value = "/usr/bin/sshd"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="LoadState=loaded\nActiveState=active\nSubState=running\n", stderr=""
        )

        finding = check_ssh("Linux")

        self.assertEqual(finding.status, Status.WARNING)

    @patch("security_evidence_reporter.checks.ssh.run_bounded")
    @patch("security_evidence_reporter.checks.ssh.shutil.which")
    def test_timeout(self, mock_which, mock_run):
        mock_which.return_value = "/usr/bin/sshd"
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd="systemctl", timeout=5
        )

        finding = check_ssh("Linux")

        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_windows(self):
        finding = check_ssh("Windows")

        self.assertEqual(
            finding.status,
            Status.NOT_APPLICABLE
        )


if __name__ == "__main__":
    unittest.main()
