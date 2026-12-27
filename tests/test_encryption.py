import subprocess
import json
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.encryption import check_encryption
from security_evidence_reporter.models import Status


def inventory(*types):
    return json.dumps({"blockdevices": [
        {"maj:min": f"8:{i}", "fstype": value}
        for i, value in enumerate(types)
    ]})


class TestEncryption(unittest.TestCase):

    @patch("security_evidence_reporter.checks.encryption.run_bounded")
    def test_luks_detected(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=inventory("vfat", "ext4", "crypto_LUKS", "btrfs"),
            stderr=""
        )

        finding = check_encryption("Linux")

        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(
            finding.evidence["luks_device_count"], "1"
        )

    @patch("security_evidence_reporter.checks.encryption.run_bounded")
    def test_no_luks(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=inventory("vfat", "ext4", "btrfs"),
            stderr=""
        )

        finding = check_encryption("Linux")

        self.assertEqual(finding.status, Status.WARNING)

    @patch("security_evidence_reporter.checks.encryption.run_bounded")
    def test_command_failure(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd="lsblk", timeout=5
        )

        finding = check_encryption("Linux")

        self.assertEqual(finding.status, Status.UNKNOWN)

    @patch("security_evidence_reporter.checks.encryption.run_bounded")
    def test_unreadable_inventory_is_unknown(self, run):
        for raw in ("", "{}", inventory(), inventory(None, None),
                    '{"blockdevices":[{"maj:min":"8:1"}]}'):
            with self.subTest(raw=raw):
                run.return_value = subprocess.CompletedProcess([], 0, raw, "")
                finding = check_encryption("Linux")
                self.assertEqual(finding.status, Status.UNKNOWN)
                self.assertNotIn("luks_device_count", finding.evidence)

    @patch("security_evidence_reporter.checks.encryption.run_bounded")
    def test_duplicate_device_counted_once(self, run):
        raw = json.dumps({"blockdevices": [
            {"maj:min": "8:1", "fstype": "crypto_LUKS"},
            {"maj:min": "8:1", "fstype": "crypto_LUKS"},
        ]})
        run.return_value = subprocess.CompletedProcess([], 0, raw, "")
        self.assertEqual(check_encryption("Linux").evidence["luks_device_count"], "1")

    def test_non_linux(self):
        finding = check_encryption("Windows")

        self.assertEqual(
            finding.status, Status.NOT_APPLICABLE
        )


if __name__ == "__main__":
    unittest.main()
