"""Simulated cross-Linux compatibility report matrix.

No real distro installations are tested here.
No security scanner or system-changing command is executed.
"""

import json
import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.check_registry import (
    list_check_specs,
)
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
    diagnose_dependencies,
)
from security_evidence_reporter.compatibility_report import (
    build_report,
    render_json,
)


OS_RELEASE = (
    "security_evidence_reporter.linux_distribution."
    "platform.freedesktop_os_release"
)

WHICH = (
    "security_evidence_reporter.compatibility_diagnostics."
    "shutil.which"
)


MATRIX = {
    "fedora": {
        "release": {
            "ID": "fedora",
            "VERSION_ID": "43",
        },
        "commands": {
            "systemctl", "lsblk", "sshd",
            "getenforce", "firewall-cmd", "ss",
        },
        "family": "fedora",
    },
    "ubuntu": {
        "release": {
            "ID": "ubuntu",
            "ID_LIKE": "debian",
            "VERSION_ID": "24.04",
        },
        "commands": {
            "systemctl", "lsblk", "sshd", "ss",
        },
        "family": "debian",
    },
    "debian": {
        "release": {
            "ID": "debian",
            "VERSION_ID": "13",
        },
        "commands": {
            "systemctl", "lsblk", "ss",
        },
        "family": "debian",
    },
    "arch": {
        "release": {
            "ID": "arch",
        },
        "commands": {
            "systemctl", "lsblk", "ss",
        },
        "family": "arch",
    },
}


def simulate(release, commands):
    """Build a real report using simulated OS inputs."""

    with patch(
        OS_RELEASE,
        return_value=release,
    ), patch(
        WHICH,
        side_effect=lambda command: (
            "/simulated/bin/" + command
            if command in commands
            else None
        ),
    ):
        diagnostics = diagnose_dependencies("Linux")

    return build_report(diagnostics)


def row_by_id(report, check_id):
    return next(
        row for row in report["checks"]
        if row["check_id"] == check_id
    )


class CrossLinuxMatrixTests(unittest.TestCase):

    def test_fedora_profile(self):
        profile = MATRIX["fedora"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )
        self.assertEqual(
            report["distribution"]["id"], "fedora"
        )
        self.assertEqual(
            report["distribution"]["family_hint"], "fedora"
        )
        self.assertTrue(all(
            row["status"] == "all_visible"
            for row in report["checks"]
        ))

    def test_ubuntu_profile(self):
        profile = MATRIX["ubuntu"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )
        self.assertEqual(
            report["distribution"]["family_hint"], "debian"
        )
        self.assertEqual(
            row_by_id(
                report, "linux.selinux.enforcement"
            )["status"],
            "none_visible",
        )
        self.assertEqual(
            row_by_id(
                report, "linux.firewalld.runtime_zones"
            )["status"],
            "none_visible",
        )

    def test_debian_profile(self):
        profile = MATRIX["debian"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )
        self.assertEqual(
            report["distribution"]["id"], "debian"
        )
        self.assertEqual(
            row_by_id(
                report, "linux.ssh.server_state"
            )["status"],
            "partial_visibility",
        )

    def test_arch_profile(self):
        profile = MATRIX["arch"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )
        self.assertEqual(
            report["distribution"]["family_hint"], "arch"
        )
        self.assertEqual(
            row_by_id(
                report, "linux.disk.luks_presence"
            )["status"],
            "all_visible",
        )

    def test_derivative_uses_family_hint(self):
        report = simulate(
            {
                "ID": "examplelinux",
                "ID_LIKE": "ubuntu debian",
            },
            {"lsblk"},
        )
        self.assertEqual(
            report["distribution"]["id"], "examplelinux"
        )
        self.assertEqual(
            report["distribution"]["family_hint"], "debian"
        )
        self.assertEqual(
            report["compatibility_status"], "not_evaluated"
        )

    def test_unknown_distribution(self):
        report = simulate(
            {"ID": "customlinux"},
            set(),
        )
        self.assertEqual(
            report["distribution"]["family_hint"], "unknown"
        )
        self.assertEqual(len(report["checks"]), 6)

    def test_missing_os_release(self):
        with patch(
            OS_RELEASE,
            side_effect=OSError("unavailable"),
        ), patch(WHICH, return_value=None):
            report = build_report(
                diagnose_dependencies("Linux")
            )
        self.assertEqual(
            report["distribution"]["detection_status"],
            "unavailable",
        )

    def test_invalid_os_release_id(self):
        report = simulate(
            {"ID": "INVALID;COMMAND"},
            set(),
        )
        self.assertEqual(
            report["distribution"]["detection_status"],
            "invalid_id",
        )

    def test_non_linux_does_not_probe_commands(self):
        with patch(OS_RELEASE) as os_release, \
             patch(WHICH) as which:
            report = build_report(
                diagnose_dependencies("Windows")
            )

        os_release.assert_not_called()
        which.assert_not_called()

        self.assertEqual(report["platform"], "non_linux")
        self.assertTrue(all(
            row["status"] == "not_applicable"
            for row in report["checks"]
        ))

    def test_registry_order_across_profiles(self):
        expected = [
            spec.check_id for spec in list_check_specs()
        ]
        for name, profile in MATRIX.items():
            with self.subTest(distribution=name):
                report = simulate(
                    profile["release"],
                    profile["commands"],
                )
                self.assertEqual(
                    [
                        row["check_id"]
                        for row in report["checks"]
                    ],
                    expected,
                )

    def test_missing_tools_never_claim_security(self):
        for name, profile in MATRIX.items():
            with self.subTest(distribution=name):
                report = simulate(
                    profile["release"],
                    set(),
                )
                self.assertEqual(
                    report["compatibility_status"],
                    "not_evaluated",
                )
                self.assertTrue(all(
                    row["status"] == "none_visible"
                    for row in report["checks"]
                ))

    def test_all_tools_never_claim_compatibility(self):
        commands = {
            command
            for group in CHECK_COMMANDS.values()
            for command in group
        }

        for name, profile in MATRIX.items():
            with self.subTest(distribution=name):
                report = simulate(
                    profile["release"],
                    commands,
                )
                self.assertEqual(
                    report["compatibility_status"],
                    "not_evaluated",
                )

    def test_no_external_commands_executed(self):
        profile = MATRIX["ubuntu"]
        with patch(
            "subprocess.run",
            side_effect=AssertionError(
                "Unexpected external command"
            ),
        ) as runner:
            report = simulate(
                profile["release"],
                profile["commands"],
            )
        runner.assert_not_called()
        self.assertEqual(len(report["checks"]), 6)

    def test_report_schema_stable(self):
        profile = MATRIX["fedora"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(
            report["report_type"],
            "remeditrace.command_visibility",
        )
        self.assertEqual(
            report["scope"],
            "local_command_visibility_only",
        )

    def test_host_identity_and_paths_excluded(self):
        profile = MATRIX["fedora"]
        payload = render_json(
            simulate(
                profile["release"],
                profile["commands"],
            )
        )

        for forbidden in (
            "/simulated/bin/",
            "hostname",
            "username",
            "assessment_id",
            "machine_id",
            "evidence",
        ):
            self.assertNotIn(forbidden, payload)

    def test_json_roundtrip_across_matrix(self):
        for name, profile in MATRIX.items():
            with self.subTest(distribution=name):
                report = simulate(
                    profile["release"],
                    profile["commands"],
                )
                serialized = render_json(report)
                self.assertEqual(
                    json.loads(serialized),
                    report,
                )


if __name__ == "__main__":
    unittest.main()
