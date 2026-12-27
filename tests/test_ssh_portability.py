"""Session 23J: portable SSH service and socket detection."""

import subprocess
import unittest

from unittest.mock import patch

from security_evidence_reporter.checks.ssh import check_ssh
from security_evidence_reporter.models import Status


MODULE = "security_evidence_reporter.checks.ssh"

UNITS = (
    "sshd.service",
    "ssh.service",
    "sshd.socket",
    "ssh.socket",
)


class SSHPortabilityTests(unittest.TestCase):

    def scan(self, states):
        calls = []

        def fake_run(command, **kwargs):
            self.assertEqual(
                command[:2],
                ["systemctl", "show"],
            )
            self.assertEqual(
                kwargs,
                {
                    "timeout": 5,
                },
            )

            unit = command[-1]
            calls.append(unit)
            state = states[unit]

            if isinstance(state, BaseException):
                raise state

            load = "not-found" if state == "not-found" else "loaded"
            active = "inactive" if state == "not-found" else state
            sub = "running" if active == "active" else "dead"
            return subprocess.CompletedProcess(
                command, 0,
                f"LoadState={load}\nActiveState={active}\nSubState={sub}\n", "",
            )

        with patch(
            MODULE + ".shutil.which",
            return_value="/usr/sbin/sshd",
        ), patch(
            MODULE + ".run_bounded",
            side_effect=fake_run,
        ):
            result = check_ssh("Linux")

        return result, calls

    def test_debian_ssh_service_active(self):
        result, calls = self.scan({
            "sshd.service": "not-found",
            "ssh.service": "active",
            "sshd.socket": "inactive",
            "ssh.socket": "inactive",
        })

        self.assertEqual(result.status, Status.WARNING)
        self.assertIn(
            "ssh.service",
            result.evidence["observed_active_units"],
        )
        self.assertEqual(calls, list(UNITS))

    def test_fedora_sshd_service_active(self):
        result, _ = self.scan({
            "sshd.service": "active",
            "ssh.service": "not-found",
            "sshd.socket": "inactive",
            "ssh.socket": "inactive",
        })

        self.assertEqual(result.status, Status.WARNING)
        self.assertEqual(
            result.evidence["service_state"],
            "active",
        )

    def test_socket_activation_is_detected(self):
        result, _ = self.scan({
            "sshd.service": "inactive",
            "ssh.service": "inactive",
            "sshd.socket": "inactive",
            "ssh.socket": "active",
        })

        self.assertEqual(result.status, Status.WARNING)
        self.assertIn(
            "ssh.socket",
            result.evidence["observed_active_units"],
        )

    def test_all_units_inactive(self):
        result, calls = self.scan({
            unit: "inactive" for unit in UNITS
        })

        self.assertEqual(result.status, Status.PASS)
        self.assertEqual(calls, list(UNITS))
        self.assertEqual(
            result.evidence["service_state"],
            "inactive",
        )

    def test_unavailable_unit_is_not_pass(self):
        result, _ = self.scan({
            "sshd.service": "inactive",
            "ssh.service": "unavailable",
            "sshd.socket": "inactive",
            "ssh.socket": "inactive",
        })

        self.assertEqual(result.status, Status.UNKNOWN)

    def test_timeout_is_not_pass(self):
        result, _ = self.scan({
            "sshd.service": "inactive",
            "ssh.service": subprocess.TimeoutExpired(
                ["systemctl", "is-active", "ssh.service"], 5
            ),
            "sshd.socket": "inactive",
            "ssh.socket": "inactive",
        })

        self.assertEqual(result.status, Status.UNKNOWN)

    def test_other_os_never_queries(self):
        with patch(
            MODULE + ".run_bounded"
        ) as runner, patch(
            MODULE + ".shutil.which"
        ) as finder:
            result = check_ssh("Windows")

        self.assertEqual(
            result.status,
            Status.NOT_APPLICABLE,
        )
        runner.assert_not_called()
        finder.assert_not_called()

    def test_missing_sshd_does_not_claim_absence(self):
        with patch(
            MODULE + ".shutil.which",
            return_value=None,
        ), patch(
            MODULE + "._known_sshd_binary_present",
            return_value=False,
        ), patch(
            MODULE + ".run_bounded",
            return_value=subprocess.CompletedProcess(
                [], 4, "not-found\n", ""
            ),
        ) as runner:
            result = check_ssh("Linux")

        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertEqual(
            result.evidence["sshd_binary_visibility"],
            "not_confirmed",
        )
        self.assertEqual(runner.call_count, 4)


if __name__ == "__main__":
    unittest.main()
