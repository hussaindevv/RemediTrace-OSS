"""Tests for multi-policy live Linux CLI."""

import contextlib
import io
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter import live_policy_set_cli as cli


RULES = [
    "linux.selinux.enforcement=enforcing",
    "linux.disk.luks_presence=1",
]


def preview(rules, statuses):
    return SimpleNamespace(evaluations=[
        SimpleNamespace(
            policy_id=rule.policy_id,
            version=rule.version,
            status=SimpleNamespace(value=status),
        )
        for rule, status in zip(rules, statuses)
    ])


class LivePolicySetTests(unittest.TestCase):

    def invoke(self, rules):
        stdout = io.StringIO()
        stderr = io.StringIO()
        args = [part for rule in rules for part in ("--rule", rule)]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_multiple_typed_rules(self):
        rules = cli.parse_rules(RULES)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[1].expected_value, 1)

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            cli.parse_rules([RULES[0], RULES[0]])

    def test_invalid_count_rejected_before_scan(self):
        with patch.object(cli, "capture_live_preview") as scan:
            code, output, error = self.invoke([
                "linux.disk.luks_presence=invalid"
            ])
        self.assertEqual(code, 2)
        scan.assert_not_called()

    def test_single_scan_evaluates_both_rules(self):
        def fake_scan(rules):
            self.assertEqual(len(rules), 2)
            return preview(rules, ["pass", "not_evaluated"])

        with patch.object(
            cli, "capture_live_preview", side_effect=fake_scan
        ) as scan:
            code, output, error = self.invoke(RULES)

        self.assertEqual(code, 0, error)
        scan.assert_called_once()
        self.assertIn("PASS", output)
        self.assertIn("NOT_EVALUATED", output)

    def test_mismatched_identity_rejected(self):
        def fake_scan(rules):
            result = preview(rules, ["pass", "pass"])
            result.evaluations[0].policy_id = "wrong"
            return result

        with patch.object(
            cli, "capture_live_preview", side_effect=fake_scan
        ):
            code, output, error = self.invoke(RULES)

        self.assertEqual(code, 2)
        self.assertIn("REFUSED", error)

    def test_private_exception_redacted(self):
        with patch.object(
            cli,
            "capture_live_preview",
            side_effect=ValueError("/home/private/secret"),
        ):
            code, output, error = self.invoke(RULES)

        self.assertEqual(code, 2)
        self.assertNotIn("/home/private", error)

    def test_excessive_rules_rejected(self):
        with self.assertRaises(ValueError):
            cli.parse_rules([RULES[0]] * 7)

    def test_main_command_help(self):
        result = subprocess.run(
            [
                sys.executable, "-m",
                "security_evidence_reporter",
                "policy-live-set", "--help",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--rule", result.stdout)


if __name__ == "__main__":
    unittest.main()
