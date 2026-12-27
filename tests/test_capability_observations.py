"""Tests for real-compatible typed PATH observations."""

import copy
from unittest.mock import patch
import unittest

import security_evidence_reporter.capability_observations as module

from security_evidence_reporter.fact_policy import (
    FactState,
    PolicyRule,
    PolicyStatus,
)

from tests.test_compatibility_compare import fixtures


STAMP = "2026-11-07T12:00:00+00:00"


class CapabilityObservationTests(unittest.TestCase):

    def setUp(self):
        self.fedora, self.debian = fixtures()

    def snapshot(self, report):
        return module.snapshot_from_report(
            report,
            collected_at=STAMP,
        )

    def rule(self, fact, expected=True):
        return PolicyRule(
            policy_id="example.capability.expectation",
            version="1.0.0",
            check_id=fact.check_id,
            fact_id=fact.fact_id,
            scope=fact.scope,
            expected_value=expected,
        )

    def test_fedora_observation_count(self):
        snapshot = self.snapshot(self.fedora)
        self.assertEqual(len(snapshot.observations), 9)

    def test_debian_observation_count(self):
        snapshot = self.snapshot(self.debian)
        self.assertEqual(len(snapshot.observations), 9)

    def test_debian_visible_count(self):
        snapshot = self.snapshot(self.debian)

        visible = sum(
            fact.value is True
            for fact in snapshot.observations
        )

        self.assertEqual(visible, 5)

    def test_debian_missing_count(self):
        snapshot = self.snapshot(self.debian)

        missing = sum(
            fact.value is False
            for fact in snapshot.observations
        )

        self.assertEqual(missing, 4)

    def test_distinct_missing_commands(self):
        snapshot = self.snapshot(self.debian)

        missing = {
            fact.fact_id
            for fact in snapshot.observations
            if fact.value is False
        }

        self.assertEqual(
            missing,
            {
                "command.sshd",
                "command.getenforce",
                "command.firewall-cmd",
            },
        )

    def test_duplicate_ssh_command_is_check_scoped(self):
        snapshot = self.snapshot(self.debian)

        sshd = [
            fact
            for fact in snapshot.observations
            if fact.fact_id == "command.sshd"
        ]

        self.assertEqual(len(sshd), 2)
        self.assertNotEqual(
            sshd[0].check_id,
            sshd[1].check_id,
        )

    def test_provenance_and_scope(self):
        snapshot = self.snapshot(self.debian)

        self.assertTrue(all(
            fact.source == module.SOURCE
            and fact.scope == module.SCOPE
            and fact.collected_at == STAMP
            and fact.privilege == "user"
            for fact in snapshot.observations
        ))

    def test_not_a_security_assessment(self):
        snapshot = self.snapshot(self.debian)

        self.assertEqual(
            snapshot.security_assessment,
            "not_performed",
        )
        self.assertEqual(
            snapshot.compatibility_status,
            "not_evaluated",
        )
        self.assertEqual(
            snapshot.authenticity,
            "not_verified",
        )

    def test_source_report_not_modified(self):
        original = copy.deepcopy(self.debian)

        self.snapshot(self.debian)

        self.assertEqual(original, self.debian)

    def test_unexpected_private_field_rejected(self):
        report = copy.deepcopy(self.debian)
        report["hostname"] = "private-host"

        with self.assertRaises(ValueError):
            self.snapshot(report)

    def test_visible_capability_expectation(self):
        snapshot = self.snapshot(self.debian)

        fact = next(
            fact
            for fact in snapshot.observations
            if fact.fact_id == "command.systemctl"
        )

        result = module.evaluate_capability_rules(
            snapshot,
            [self.rule(fact)],
        )

        self.assertEqual(
            result[0].status,
            PolicyStatus.PASS,
        )

    def test_missing_capability_expectation(self):
        snapshot = self.snapshot(self.debian)

        fact = next(
            fact
            for fact in snapshot.observations
            if fact.fact_id == "command.getenforce"
        )

        result = module.evaluate_capability_rules(
            snapshot,
            [self.rule(fact)],
        )

        self.assertEqual(
            result[0].status,
            PolicyStatus.FAIL,
        )

    def test_non_capability_rule_rejected(self):
        snapshot = self.snapshot(self.debian)
        fact = snapshot.observations[0]

        rule = self.rule(fact)
        from dataclasses import replace

        rule = replace(rule, scope="local_host")

        with self.assertRaises(ValueError):
            module.evaluate_capability_rules(
                snapshot,
                [rule],
            )

    def test_missing_capability_fact_not_evaluated(self):
        snapshot = self.snapshot(self.debian)
        fact = snapshot.observations[0]

        rule = self.rule(fact)

        from dataclasses import replace
        rule = replace(rule, fact_id="command.nonexistent")

        result = module.evaluate_capability_rules(
            snapshot,
            [rule],
        )

        self.assertEqual(
            result[0].status,
            PolicyStatus.NOT_EVALUATED,
        )

    def test_live_capture_uses_existing_probe(self):
        with patch.object(
            module,
            "live_smoke_report",
            return_value=self.fedora,
        ) as probe:
            snapshot = module.capture_live_snapshot()

        probe.assert_called_once_with()
        self.assertEqual(len(snapshot.observations), 9)

    def test_summary_is_conservative(self):
        snapshot = self.snapshot(self.debian)

        text = module.summarize_snapshot(snapshot)

        self.assertIn(
            "Typed observations: 9",
            text,
        )
        self.assertIn(
            "Security assessment: NOT PERFORMED",
            text,
        )
        self.assertIn(
            "Compatibility: NOT EVALUATED",
            text,
        )


if __name__ == "__main__":
    unittest.main()
