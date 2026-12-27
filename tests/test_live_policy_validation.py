"""Regression tests for live policy input validation."""

import contextlib
import io
import unittest
from unittest.mock import patch

from security_evidence_reporter import live_policy_cli
from security_evidence_reporter import live_policy_set_cli

from security_evidence_reporter.live_policy_validation import (
    LiveExpectationError,
    accepted_expectation,
    policy_expectation_help,
    validate_live_rules,
)


FIREWALL = "linux.firewalld.service"


class LivePolicyValidationTests(unittest.TestCase):

    def test_firewalld_accepted_values(self):
        self.assertEqual(
            accepted_expectation(FIREWALL),
            "active, inactive, failed",
        )

    def test_invalid_firewalld_value_rejected(self):
        rules = live_policy_set_cli.parse_rules([
            FIREWALL + "=false"
        ])

        with self.assertRaisesRegex(
            LiveExpectationError,
            "active, inactive, failed",
        ):
            validate_live_rules(rules)

    def test_valid_firewalld_value_accepted(self):
        rules = live_policy_set_cli.parse_rules([
            FIREWALL + "=inactive"
        ])
        validate_live_rules(rules)

    def test_help_covers_all_registered_checks(self):
        text = policy_expectation_help()

        for check_id in (
            "linux.firewalld.service",
            "linux.disk.luks_presence",
            "linux.ssh.server_state",
            "linux.selinux.enforcement",
            "linux.firewalld.runtime_zones",
            "linux.ssh.exposure_configuration",
        ):
            self.assertIn(check_id + ":", text)

    def test_single_cli_rejects_before_collection(self):
        errors = io.StringIO()

        with patch.object(
            live_policy_cli, "capture_live_preview"
        ) as scan:
            with contextlib.redirect_stderr(errors):
                code = live_policy_cli.main([
                    "--check", FIREWALL,
                    "--expect", "false",
                ])

        self.assertEqual(code, 2)
        scan.assert_not_called()
        self.assertIn(
            "active, inactive, failed",
            errors.getvalue(),
        )

    def test_batch_cli_rejects_before_collection(self):
        errors = io.StringIO()

        with patch.object(
            live_policy_set_cli, "capture_live_preview"
        ) as scan:
            with contextlib.redirect_stderr(errors):
                code = live_policy_set_cli.main([
                    "--rule", FIREWALL + "=false",
                    "--rule", "linux.disk.luks_presence=1",
                ])

        self.assertEqual(code, 2)
        scan.assert_not_called()
        self.assertIn(
            "active, inactive, failed",
            errors.getvalue(),
        )

    def test_unknown_check_rejected(self):
        with self.assertRaises(LiveExpectationError):
            accepted_expectation("unknown.check")


if __name__ == "__main__":
    unittest.main()
