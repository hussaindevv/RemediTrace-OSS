import unittest

from security_evidence_reporter.observation_panel import (
    presentation_rows,
)


def change(check_id, key, before, after):
    return {
        "check_id": check_id,
        "key": key,
        "before_value": before,
        "after_value": after,
        "change_type": "changed",
        "provenance_changed": False,
    }


class ObservationPanelPolishTests(unittest.TestCase):

    def test_luks_names_are_readable(self):
        rows = presentation_rows([
            change(
                "linux.disk.luks_presence",
                "luks_device_count",
                1, 2,
            )
        ])
        self.assertEqual(rows[0][0], "LUKS encryption")
        self.assertEqual(rows[0][1], "Detected LUKS devices")

    def test_ssh_setting_name(self):
        rows = presentation_rows([
            change(
                "linux.ssh.exposure_configuration",
                "config.permitrootlogin",
                "yes", "no",
            )
        ])
        self.assertEqual(rows[0][0], "OpenSSH configuration")
        self.assertEqual(rows[0][1], "PermitRootLogin")

    def test_unknown_ids_are_preserved(self):
        rows = presentation_rows([
            change("custom.check", "custom.fact", 1, 2)
        ])
        self.assertEqual(rows[0][0], "custom.check")
        self.assertEqual(rows[0][1], "custom.fact")

    def test_values_are_preserved(self):
        rows = presentation_rows([
            change(
                "linux.firewalld.service",
                "state",
                "inactive", "active",
            )
        ])
        self.assertEqual(rows[0][2], "inactive")
        self.assertEqual(rows[0][3], "active")


if __name__ == "__main__":
    unittest.main()
