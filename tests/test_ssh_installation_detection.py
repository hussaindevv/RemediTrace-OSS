"""Session 23K SSH installation and activation tests."""

import subprocess
import unittest
from unittest.mock import patch

import security_evidence_reporter.checks.ssh as ssh
from security_evidence_reporter.models import Status


MODULE = "security_evidence_reporter.checks.ssh"

UNITS = (
    "sshd.service",
    "ssh.service",
    "sshd.socket",
    "ssh.socket",
)


def scan(states, in_path=False, known_file=False):
    def fake_run(command, **kwargs):
        assert command[:2] == ["systemctl", "show"]
        assert kwargs["timeout"] == 5

        state = states[command[-1]]

        load = "not-found" if state == "not-found" else "loaded"
        active = "inactive" if state == "not-found" else state
        sub = "running" if active == "active" else "dead"
        return subprocess.CompletedProcess(
            command, 0,
            f"LoadState={load}\nActiveState={active}\nSubState={sub}\n", "",
        )

    with patch(
        MODULE + ".shutil.which",
        return_value=(
            "/usr/sbin/sshd" if in_path else None
        ),
    ), patch(
        MODULE + "._known_sshd_binary_present",
        return_value=known_file,
    ) as location_probe, patch(
        MODULE + ".run_bounded",
        side_effect=fake_run,
    ) as runner:
        result = ssh.check_ssh("Linux")

    return result, runner, location_probe


class SSHInstallationDetectionTests(unittest.TestCase):

    def test_active_service_even_without_path(self):
        states = dict.fromkeys(UNITS, "inactive")
        states["ssh.service"] = "active"

        result, runner, _ = scan(states)

        self.assertEqual(result.status, Status.WARNING)
        self.assertEqual(runner.call_count, 4)

    def test_active_socket_even_without_path(self):
        states = dict.fromkeys(UNITS, "inactive")
        states["ssh.socket"] = "active"

        result, _, _ = scan(states)

        self.assertEqual(result.status, Status.WARNING)
        self.assertIn(
            "ssh.socket",
            result.evidence["observed_active_units"],
        )

    def test_common_location_with_inactive_units(self):
        states = dict.fromkeys(UNITS, "inactive")

        result, _, _ = scan(
            states,
            in_path=False,
            known_file=True,
        )

        self.assertEqual(result.status, Status.PASS)
        self.assertEqual(
            result.evidence["sshd_binary_visibility"],
            "common_file_present",
        )

    def test_absent_binary_with_inactive_units_unknown(self):
        states = dict.fromkeys(UNITS, "inactive")

        result, _, _ = scan(states)

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(
            result.evidence["sshd_binary_visibility"],
            "not_confirmed",
        )

    def test_path_visible_retains_fedora_behavior(self):
        states = dict.fromkeys(UNITS, "inactive")

        result, _, location_probe = scan(
            states,
            in_path=True,
        )

        self.assertEqual(result.status, Status.PASS)
        self.assertEqual(
            result.evidence["sshd_binary_visibility"],
            "path_visible",
        )
        location_probe.assert_not_called()

    def test_unrecognized_units_without_binary_unknown(self):
        states = dict.fromkeys(UNITS, "not-found")

        result, _, _ = scan(states)

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertNotEqual(
            result.status,
            Status.NOT_APPLICABLE,
        )

    def test_known_location_probe_is_read_only(self):
        with patch(
            MODULE + ".Path.is_file",
            return_value=True,
        ) as probe, patch(
            MODULE + ".run_bounded",
            side_effect=AssertionError(
                "External command executed"
            ),
        ) as runner:
            present = ssh._known_sshd_binary_present()

        self.assertTrue(present)
        probe.assert_called_once()
        runner.assert_not_called()

    def test_non_linux_skips_all_probes(self):
        with patch(
            MODULE + ".shutil.which"
        ) as path_probe, patch(
            MODULE + "._known_sshd_binary_present"
        ) as location_probe, patch(
            MODULE + ".run_bounded"
        ) as runner:
            result = ssh.check_ssh("Windows")

        self.assertEqual(
            result.status,
            Status.NOT_APPLICABLE,
        )
        path_probe.assert_not_called()
        location_probe.assert_not_called()
        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
