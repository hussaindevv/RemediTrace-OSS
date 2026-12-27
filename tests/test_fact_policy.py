"""Phase 3 observation/policy contract tests."""

from dataclasses import FrozenInstanceError, replace
import unittest

from security_evidence_reporter.fact_policy import (
    FactState,
    Observation,
    PolicyRule,
    PolicyStatus,
    evaluate_policy,
)


class FactPolicyTests(unittest.TestCase):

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

    def decision(self, fact=None, rule=None):
        return evaluate_policy(
            self.fact if fact is None else fact,
            self.rule if rule is None else rule,
        ).status

    def test_matching_fact_passes(self):
        self.assertEqual(
            self.decision(),
            PolicyStatus.PASS,
        )

    def test_different_value_fails(self):
        self.assertEqual(
            self.decision(fact=replace(self.fact, value=True)),
            PolicyStatus.FAIL,
        )

    def test_unavailable_is_not_evaluated(self):
        fact = replace(
            self.fact,
            state=FactState.UNAVAILABLE,
            value=None,
        )
        self.assertEqual(
            self.decision(fact=fact),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_error_is_not_evaluated(self):
        fact = replace(
            self.fact,
            state=FactState.ERROR,
            value=None,
            error_code="permission_denied",
        )
        self.assertEqual(
            self.decision(fact=fact),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_not_applicable_is_not_evaluated(self):
        fact = replace(
            self.fact,
            state=FactState.NOT_APPLICABLE,
            value=None,
        )
        self.assertEqual(
            self.decision(fact=fact),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_fact_identity_mismatch_is_not_evaluated(self):
        rule = replace(self.rule, fact_id="another_fact")
        self.assertEqual(
            self.decision(rule=rule),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_scope_mismatch_is_not_evaluated(self):
        rule = replace(self.rule, scope="another_scope")
        self.assertEqual(
            self.decision(rule=rule),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_boolean_is_not_integer(self):
        rule = replace(self.rule, expected_value=0)
        self.assertEqual(
            self.decision(rule=rule),
            PolicyStatus.NOT_EVALUATED,
        )

    def test_unavailable_cannot_contain_value(self):
        with self.assertRaises(ValueError):
            replace(self.fact, state=FactState.UNAVAILABLE)

    def test_error_requires_error_code(self):
        with self.assertRaises(ValueError):
            replace(
                self.fact,
                state=FactState.ERROR,
                value=None,
            )

    def test_timezone_required(self):
        with self.assertRaises(ValueError):
            replace(
                self.fact,
                collected_at="2026-11-07T12:00:00",
            )

    def test_source_required(self):
        with self.assertRaises(ValueError):
            replace(self.fact, source="")

    def test_invalid_policy_version_rejected(self):
        with self.assertRaises(ValueError):
            replace(self.rule, version="latest")

    def test_observation_is_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            self.fact.value = True

    def test_policy_version_retained(self):
        result = evaluate_policy(self.fact, self.rule)
        self.assertEqual(result.policy_id, self.rule.policy_id)
        self.assertEqual(result.version, "1.0.0")


if __name__ == "__main__":
    unittest.main()
