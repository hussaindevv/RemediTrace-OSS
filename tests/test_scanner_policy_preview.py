"""Tests for opt-in scanner-derived policy evaluation."""

import copy
from dataclasses import replace
import unittest
from unittest.mock import patch

import security_evidence_reporter.scanner_policy_preview as workflow

from security_evidence_reporter.fact_policy import (
    PolicyRule,
    PolicyStatus,
)

from security_evidence_reporter.scanner_fact_bridge import FACT_IDS
from tests.test_scanner_fact_bridge import example


class ScannerPolicyPreviewTests(unittest.TestCase):

    def setUp(self):
        self.report = example()

        self.rule = PolicyRule(
            policy_id="example.disk.luks_count",
            version="1.0.0",
            check_id="linux.disk.luks_presence",
            fact_id=FACT_IDS["linux.disk.luks_presence"],
            scope="limited_legacy_scan",
            expected_value=2,
        )

    def preview(self, rules=None):
        if rules is None:
            rules = [self.rule]

        return workflow.evaluate_assessment_preview(
            self.report,
            rules,
        )

    def test_matching_observation_passes(self):
        result = self.preview()
        self.assertEqual(
            result.evaluations[0].status,
            PolicyStatus.PASS,
        )

    def test_different_observation_fails(self):
        rule = replace(self.rule, expected_value=3)
        result = self.preview([rule])

        self.assertEqual(
            result.evaluations[0].status,
            PolicyStatus.FAIL,
        )

    def test_missing_fact_not_evaluated(self):
        self.report["findings"][1]["evidence"] = {}

        result = self.preview()

        self.assertEqual(
            result.evaluations[0].status,
            PolicyStatus.NOT_EVALUATED,
        )

    def test_unknown_legacy_status_does_not_erase_fact(self):
        # Example fixture uses legacy "unknown" status.
        result = self.preview()

        self.assertEqual(
            result.evaluations[0].status,
            PolicyStatus.PASS,
        )

    def test_inactive_ssh_does_not_prove_absence(self):
        self.report["findings"][2]["evidence"] = {
            "unit.sshd.service": "inactive",
        }

        rule = PolicyRule(
            policy_id="example.ssh.activation",
            version="1.0.0",
            check_id="linux.ssh.server_state",
            fact_id=FACT_IDS["linux.ssh.server_state"],
            scope="limited_legacy_scan",
            expected_value=False,
        )

        result = self.preview([rule])

        self.assertEqual(
            result.evaluations[0].status,
            PolicyStatus.NOT_EVALUATED,
        )

    def test_wrong_expected_type_rejected(self):
        rule = replace(self.rule, expected_value=True)

        with self.assertRaises(ValueError):
            self.preview([rule])

    def test_invalid_selinux_mode_rejected(self):
        rule = PolicyRule(
            policy_id="example.selinux.mode",
            version="1.0.0",
            check_id="linux.selinux.enforcement",
            fact_id=FACT_IDS["linux.selinux.enforcement"],
            scope="limited_legacy_scan",
            expected_value="super_secure",
        )

        with self.assertRaises(ValueError):
            self.preview([rule])

    def test_negative_count_rejected(self):
        rule = replace(self.rule, expected_value=-1)

        with self.assertRaises(ValueError):
            self.preview([rule])

    def test_wrong_scope_rejected(self):
        rule = replace(self.rule, scope="local_host")

        with self.assertRaises(ValueError):
            self.preview([rule])

    def test_wrong_fact_identity_rejected(self):
        rule = replace(
            self.rule,
            fact_id="incorrect_fact",
        )

        with self.assertRaises(ValueError):
            self.preview([rule])

    def test_duplicate_policy_ids_rejected(self):
        with self.assertRaises(ValueError):
            self.preview([self.rule, self.rule])

    def test_invalid_rule_object_rejected(self):
        with self.assertRaises(TypeError):
            self.preview([{"policy": "invalid"}])

    def test_assessment_not_mutated(self):
        original = copy.deepcopy(self.report)

        self.preview()

        self.assertEqual(self.report, original)

    def test_legacy_schema_preserved(self):
        result = self.preview()

        self.assertEqual(result.schema_version, 1)
        self.assertEqual(self.report["schema_version"], 1)
        self.assertNotIn("observations", self.report)
        self.assertNotIn("policies", self.report)

    def test_live_scanner_called_once(self):
        with patch.object(
            workflow,
            "create_assessment",
            return_value=self.report,
        ) as scanner:
            result = workflow.capture_live_preview(
                [self.rule],
            )

        scanner.assert_called_once_with()
        self.assertEqual(len(result.observations), 6)

    def test_empty_policy_pack_allowed(self):
        result = self.preview([])

        self.assertEqual(result.evaluations, ())
        self.assertEqual(len(result.observations), 6)

    def test_policy_version_and_identity_retained(self):
        result = self.preview()

        self.assertEqual(
            result.evaluations[0].version,
            "1.0.0",
        )
        self.assertEqual(
            result.evaluations[0].policy_id,
            self.rule.policy_id,
        )


if __name__ == "__main__":
    unittest.main()
