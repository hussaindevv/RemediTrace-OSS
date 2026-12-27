"""Tests for safe cross-Linux command diagnostics."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.check_registry import (
    list_check_specs,
)
from security_evidence_reporter.linux_distribution import (
    DistributionProfile,
)
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
    diagnose_dependencies,
)


MODULE = "security_evidence_reporter.compatibility_diagnostics"


def fedora_profile():
    return DistributionProfile(
        "fedora",
        (),
        "43",
        "fedora",
        "identified",
    )


class CompatibilityDiagnosticsTests(unittest.TestCase):

    def inspect(self, available):
        with patch(
            MODULE + ".identify_distribution",
            return_value=fedora_profile(),
        ), patch(
            MODULE + ".shutil.which",
            side_effect=lambda command: (
                "/usr/bin/" + command
                if command in available
                else None
            ),
        ) as probe:
            result = diagnose_dependencies("Linux")
            calls = list(probe.call_args_list)

        return result, calls

    def test_catalog_covers_registered_checks(self):
        registered = {
            spec.check_id for spec in list_check_specs()
        }
        self.assertEqual(set(CHECK_COMMANDS), registered)

    def test_diagnostics_follow_registry_order(self):
        report, _ = self.inspect(set())
        self.assertEqual(
            [row.check_id for row in report.check_diagnostics],
            [spec.check_id for spec in list_check_specs()],
        )

    def test_all_commands_visible(self):
        commands = {
            command
            for group in CHECK_COMMANDS.values()
            for command in group
        }
        report, _ = self.inspect(commands)
        self.assertTrue(all(
            row.status == "all_visible"
            for row in report.check_diagnostics
        ))

    def test_partial_visibility(self):
        report, _ = self.inspect({"systemctl"})
        row = next(
            row for row in report.check_diagnostics
            if row.check_id == "linux.ssh.server_state"
        )
        self.assertEqual(row.status, "partial_visibility")
        self.assertEqual(row.visible_commands, ("systemctl",))
        self.assertEqual(row.missing_commands, ("sshd",))

    def test_no_commands_visible(self):
        report, _ = self.inspect(set())
        self.assertTrue(all(
            row.status == "none_visible"
            for row in report.check_diagnostics
        ))

    def test_each_command_probed_once(self):
        _, calls = self.inspect(set())
        names = [call.args[0] for call in calls]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(
            set(names),
            {
                "systemctl", "lsblk", "sshd",
                "getenforce", "firewall-cmd", "ss",
            },
        )

    def test_non_linux_never_probes(self):
        with patch(MODULE + ".shutil.which") as probe, \
             patch(MODULE + ".identify_distribution") as distro:
            report = diagnose_dependencies("Windows")

        probe.assert_not_called()
        distro.assert_not_called()
        self.assertTrue(all(
            row.status == "not_applicable"
            for row in report.check_diagnostics
        ))

    def test_platform_autodetection(self):
        with patch(
            MODULE + ".platform.system",
            return_value="Linux",
        ), patch(
            MODULE + ".identify_distribution",
            return_value=fedora_profile(),
        ), patch(
            MODULE + ".shutil.which",
            return_value=None,
        ):
            report = diagnose_dependencies()

        self.assertEqual(report.os_name, "Linux")

    def test_unknown_distro_still_diagnoses(self):
        profile = DistributionProfile(
            "unknown", (), "", "unknown", "unavailable"
        )
        with patch(
            MODULE + ".identify_distribution",
            return_value=profile,
        ), patch(
            MODULE + ".shutil.which",
            return_value=None,
        ):
            report = diagnose_dependencies("Linux")

        self.assertEqual(report.distro_id, "unknown")
        self.assertEqual(len(report.check_diagnostics), 6)

    def test_registry_drift_is_rejected(self):
        with patch(
            MODULE + ".list_check_specs",
            return_value=list_check_specs()[:-1],
        ):
            with self.assertRaises(ValueError):
                diagnose_dependencies("Linux")

    def test_no_external_commands_executed(self):
        with patch(
            "subprocess.run",
            side_effect=AssertionError("Command executed"),
        ), patch(
            MODULE + ".identify_distribution",
            return_value=fedora_profile(),
        ), patch(
            MODULE + ".shutil.which",
            return_value=None,
        ):
            report = diagnose_dependencies("Linux")

        self.assertEqual(len(report.check_diagnostics), 6)

    def test_no_security_or_support_claim(self):
        report, _ = self.inspect({"systemctl"})
        self.assertEqual(
            report.compatibility_status,
            "not_evaluated",
        )
        self.assertNotIn(
            "security_status",
            vars(report),
        )
        self.assertTrue(all(
            "verdict" not in vars(row)
            for row in report.check_diagnostics
        ))


if __name__ == "__main__":
    unittest.main()
