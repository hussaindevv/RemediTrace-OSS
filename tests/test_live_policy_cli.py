"""Tests for live Linux policy command integration."""

import contextlib
import io
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter import live_policy_cli


CHECK = "linux.selinux.enforcement"


def fake_preview(status, policy_id="remeditrace_live_preview"):
    evaluation = SimpleNamespace(
        policy_id=policy_id,
        version="1.0.0",
        status=SimpleNamespace(value=status),
    )
    return SimpleNamespace(evaluations=[evaluation])


class LivePolicyCLITests(unittest.TestCase):

    def invoke(self, *args):
        output = io.StringIO()
        errors = io.StringIO()

        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            code = live_policy_cli.main(list(args))

        return code, output.getvalue(), errors.getvalue()

    def test_live_pass_uses_existing_scanner(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
            return_value=fake_preview("pass"),
        ) as scanner:
            code, output, errors = self.invoke(
                "--check", CHECK,
                "--expect", "enforcing",
            )

        self.assertEqual(code, 0, errors)
        scanner.assert_called_once()
        self.assertEqual(
            scanner.call_args.args[0][0].expected_value,
            "enforcing",
        )
        self.assertIn("Policy result: PASS", output)
        self.assertIn("No remediation performed", output)

    def test_not_evaluated_is_not_success_claim(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
            return_value=fake_preview("not_evaluated"),
        ):
            code, output, errors = self.invoke(
                "--check", CHECK,
                "--expect", "enforcing",
            )

        self.assertEqual(code, 0, errors)
        self.assertIn("NOT_EVALUATED", output)
        self.assertIn("Insufficient", output)

    def test_invalid_count_does_not_start_scanner(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
        ) as scanner:
            code, output, errors = self.invoke(
                "--check", "linux.disk.luks_presence",
                "--expect", "not-a-number",
            )

        self.assertEqual(code, 2)
        scanner.assert_not_called()
        self.assertIn("REFUSED", errors)

    def test_invalid_boolean_does_not_start_scanner(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
        ) as scanner:
            code, output, errors = self.invoke(
                "--check", "linux.ssh.server_state",
                "--expect", "maybe",
            )

        self.assertEqual(code, 2)
        scanner.assert_not_called()

    def test_scanner_error_does_not_leak_private_path(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
            side_effect=ValueError(
                "Private /home/example/secret"
            ),
        ):
            code, output, errors = self.invoke(
                "--check", CHECK,
                "--expect", "enforcing",
            )

        self.assertEqual(code, 2)
        self.assertIn("REFUSED", errors)
        self.assertNotIn("/home/example/", errors)

    def test_wrong_policy_identity_is_rejected(self):
        with patch.object(
            live_policy_cli,
            "capture_live_preview",
            return_value=fake_preview(
                "pass",
                policy_id="different_policy",
            ),
        ):
            code, output, errors = self.invoke(
                "--check", CHECK,
                "--expect", "enforcing",
            )

        self.assertEqual(code, 2)
        self.assertIn("REFUSED", errors)

    def test_main_application_exposes_live_command(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "security_evidence_reporter",
                "policy-live",
                "--help",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        self.assertEqual(
            result.returncode,
            0,
            result.stderr,
        )
        self.assertIn("--check", result.stdout)
        self.assertIn("--expect", result.stdout)


if __name__ == "__main__":
    unittest.main()
