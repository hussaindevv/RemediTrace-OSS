"""Scanner integration regressions using synthetic failures, never live probes."""
import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.command_runner import OutputLimitExceeded
from security_evidence_reporter.checks import (
    encryption, firewall, firewall_config, selinux, ssh, ssh_inspection,
)
from security_evidence_reporter.models import Status


class BoundedScannerTests(unittest.TestCase):
    def test_encryption_limit_no_count(self):
        with patch.object(encryption, "run_bounded", side_effect=OutputLimitExceeded):
            result = encryption.check_encryption("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertNotIn("luks_device_count", result.evidence)
        self.assertEqual(result.evidence["error"], "OutputLimitExceeded")

    def test_firewall_limit_no_pass(self):
        with patch.object(firewall, "run_bounded", side_effect=OutputLimitExceeded):
            result = firewall.check_firewalld("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(result.evidence["error"], "OutputLimitExceeded")

    def test_firewall_load_limit_no_inactive_fact(self):
        with patch.object(firewall, "run_bounded", side_effect=[
            subprocess.CompletedProcess([], 3, "inactive", ""), OutputLimitExceeded,
        ]):
            result = firewall.check_firewalld("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(result.evidence["load_state"], "unavailable")

    def test_zone_limit_no_count(self):
        with patch.object(firewall_config, "run_bounded", side_effect=[
            subprocess.CompletedProcess([], 0, "running", ""), OutputLimitExceeded,
        ]):
            result = firewall_config.check_firewall_config("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertNotIn("active_zone_count", result.evidence)
        self.assertEqual(result.evidence["zones_query_error"], "OutputLimitExceeded")

    def test_selinux_limit_fallback_unavailable(self):
        with patch.object(selinux, "run_bounded", side_effect=OutputLimitExceeded), patch.object(selinux, "SELINUX_ENFORCE_PATH") as path:
            path.read_text.side_effect = FileNotFoundError
            result = selinux.check_selinux("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(result.evidence["command_error"], "OutputLimitExceeded")

    def test_selinux_invalid_encoding_uses_independent_fallback(self):
        error = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")
        with patch.object(selinux, "run_bounded", side_effect=error), patch.object(selinux, "SELINUX_ENFORCE_PATH") as path:
            path.read_text.return_value = "1\n"
            result = selinux.check_selinux("Linux")
        self.assertEqual(result.status, Status.PASS)
        self.assertEqual(result.evidence["source"], "selinuxfs")
        self.assertEqual(result.evidence["command_error"], "UnicodeDecodeError")

    def test_ssh_limit_no_active_fact(self):
        with patch.object(ssh, "run_bounded", side_effect=OutputLimitExceeded) as runner, patch.object(ssh.shutil, "which", return_value="/usr/sbin/sshd"):
            result = ssh.check_ssh("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(runner.call_count, 4)
        self.assertEqual(result.evidence["unit.sshd.service"], "query_error:OutputLimitExceeded")

    def test_ssh_inspection_limit_no_config_or_listener_fact(self):
        with patch.object(ssh_inspection, "run_bounded", side_effect=OutputLimitExceeded) as runner, patch.object(ssh_inspection.shutil, "which", side_effect=lambda name: "/usr/bin/" + name):
            result = ssh_inspection.check_ssh_inspection("Linux")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(runner.call_count, 6)
        self.assertEqual(result.evidence["sshd_T_status"], "query_error:OutputLimitExceeded")
        self.assertEqual(result.evidence["tcp_listener_query"], "query_error:OutputLimitExceeded")
        self.assertNotIn("candidate_tcp_listeners", result.evidence)
        self.assertFalse(any(key.startswith("config.") for key in result.evidence))


if __name__ == "__main__":
    unittest.main()
