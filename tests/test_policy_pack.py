"""Tests for conservative versioned policy packs."""

from dataclasses import replace
import unittest

from security_evidence_reporter.fact_policy import (
    FactState,
    Observation,
    PolicyRule,
    PolicyStatus,
)

from security_evidence_reporter.policy_pack import (
    compare_policy_packs,
    evaluate_policy_pack,
)


class PolicyPackTests(unittest.TestCase):

    def setUp(self):
        self.fact = Observation(
            check_id="linux.ssh.server_state",
            fact_id="ssh_service_active",
            scope="local_host",
            state=FactState.OBSERVED,
            value=False,
            source="systemctl",
            privilege="user",
            collected_at="2026-11-07T12:00:00+00:00",
        )

        self.rule = PolicyRule(
            policy_id="example.ssh.service_inactive",
            version="1.0.0",
            check_id=self.fact.check_id,
            fact_id=self.fact.fact_id,
            scope=self.fact.scope,
            expected_value=False,
        )

    def test_pass_and_fail_are_ordered(self):
        another = replace(
            self.rule,
            policy_id="example.aaa.requires_active",
            expected_value=True,
        )

        results = evaluate_policy_pack(
            [self.fact],
            [self.rule, another],
        )

        self.assertEqual(
            [item.status for item in results],
            [PolicyStatus.FAIL, PolicyStatus.PASS],
        )

    def test_missing_fact_not_evaluated(self):
        result = evaluate_policy_pack(
            [],
            [self.rule],
        )[0]

        self.assertEqual(
            result.status,
            PolicyStatus.NOT_EVALUATED,
        )
        self.assertEqual(result.reason, "fact_missing")

    def test_unavailable_fact_not_evaluated(self):
        fact = replace(
            self.fact,
            state=FactState.UNAVAILABLE,
            value=None,
        )

        result = evaluate_policy_pack(
            [fact],
            [self.rule],
        )[0]

        self.assertEqual(
            result.status,
            PolicyStatus.NOT_EVALUATED,
        )

    def test_duplicate_facts_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_policy_pack(
                [self.fact, self.fact],
                [self.rule],
            )

    def test_duplicate_policy_ids_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_policy_pack(
                [self.fact],
                [self.rule, self.rule],
            )

    def test_invalid_fact_rejected(self):
        with self.assertRaises(TypeError):
            evaluate_policy_pack(
                [{}],
                [self.rule],
            )

    def test_invalid_rule_rejected(self):
        with self.assertRaises(TypeError):
            evaluate_policy_pack(
                [self.fact],
                [{}],
            )

    def test_non_sequence_rejected(self):
        with self.assertRaises(TypeError):
            evaluate_policy_pack(
                {"fact": self.fact},
                [self.rule],
            )

    def test_new_policy_can_change_verdict(self):
        updated = replace(
            self.rule,
            version="1.1.0",
            expected_value=True,
        )

        result = compare_policy_packs(
            [self.fact],
            [self.rule],
            [updated],
        )[0]

        self.assertEqual(
            result.before_status,
            PolicyStatus.PASS,
        )
        self.assertEqual(
            result.after_status,
            PolicyStatus.FAIL,
        )
        self.assertTrue(result.outcome_changed)
        self.assertTrue(result.expected_value_changed)

    def test_version_bump_same_rule(self):
        updated = replace(
            self.rule,
            version="1.0.1",
        )

        result = compare_policy_packs(
            [self.fact],
            [self.rule],
            [updated],
        )[0]

        self.assertTrue(result.version_changed)
        self.assertFalse(result.outcome_changed)
        self.assertFalse(result.expected_value_changed)

    def test_rule_edit_requires_version_bump(self):
        updated = replace(
            self.rule,
            expected_value=True,
        )

        with self.assertRaises(ValueError):
            compare_policy_packs(
                [self.fact],
                [self.rule],
                [updated],
            )

    def test_version_downgrade_rejected(self):
        updated = replace(
            self.rule,
            version="0.9.9",
        )

        with self.assertRaises(ValueError):
            compare_policy_packs(
                [self.fact],
                [self.rule],
                [updated],
            )

    def test_fact_identity_change_rejected(self):
        updated = replace(
            self.rule,
            version="1.1.0",
            fact_id="another_fact",
        )

        with self.assertRaises(ValueError):
            compare_policy_packs(
                [self.fact],
                [self.rule],
                [updated],
            )

    def test_policy_ids_must_match(self):
        updated = replace(
            self.rule,
            policy_id="other.policy.identifier",
        )

        with self.assertRaises(ValueError):
            compare_policy_packs(
                [self.fact],
                [self.rule],
                [updated],
            )

    def test_bool_int_rule_change_requires_bump(self):
        updated = replace(
            self.rule,
            expected_value=0,
        )

        with self.assertRaises(ValueError):
            compare_policy_packs(
                [self.fact],
                [self.rule],
                [updated],
            )

    def test_missing_fact_cannot_prove_improvement(self):
        updated = replace(
            self.rule,
            version="1.0.1",
            expected_value=True,
        )

        result = compare_policy_packs(
            [],
            [self.rule],
            [updated],
        )[0]

        self.assertEqual(
            result.before_status,
            PolicyStatus.NOT_EVALUATED,
        )
        self.assertEqual(
            result.after_status,
            PolicyStatus.NOT_EVALUATED,
        )
        self.assertFalse(result.outcome_changed)
        self.assertFalse(
            hasattr(result, "security_improved")
        )


if __name__ == "__main__":
    unittest.main()
