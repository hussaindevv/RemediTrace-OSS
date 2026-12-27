"""Versioned policy evaluation over existing typed facts.

Prototype only. No scanners, file writes, uploads, or
automatic conclusions about security improvements.
"""

from dataclasses import asdict, dataclass
import hashlib
import json

from security_evidence_reporter.fact_policy import (
    Observation,
    PolicyEvaluation,
    PolicyRule,
    PolicyStatus,
    evaluate_policy,
)


def _facts(observations):
    if not isinstance(observations, (tuple, list)):
        raise TypeError("Observations must be a list or tuple")

    indexed = {}

    for fact in observations:
        if not isinstance(fact, Observation):
            raise TypeError("Expected typed Observation")

        key = (fact.check_id, fact.fact_id, fact.scope)

        if key in indexed:
            raise ValueError("Duplicate fact identity")

        indexed[key] = fact

    return indexed


def _rules(rules):
    if not isinstance(rules, (tuple, list)):
        raise TypeError("Rules must be a list or tuple")

    indexed = {}

    for rule in rules:
        if not isinstance(rule, PolicyRule):
            raise TypeError("Expected typed PolicyRule")

        if rule.policy_id in indexed:
            raise ValueError("Duplicate policy ID")

        indexed[rule.policy_id] = rule

    return indexed


def policy_pack_sha256(rules):
    """Fingerprint exact versioned rule definitions, independent of input order.

    This is a definition digest, not a signature or evidence fingerprint.
    Existing IDs and versions are included verbatim; changing an ID, version,
    target, scope or typed expectation changes the canonical input.
    """
    policies = _rules(rules)
    records = [asdict(policies[key]) for key in sorted(policies)]
    raw = json.dumps(
        {"format": "remeditrace-policy-definitions-v1", "rules": records},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _evaluation(facts, rule):
    key = (rule.check_id, rule.fact_id, rule.scope)

    if key not in facts:
        return PolicyEvaluation(
            policy_id=rule.policy_id,
            version=rule.version,
            status=PolicyStatus.NOT_EVALUATED,
            reason="fact_missing",
        )

    return evaluate_policy(facts[key], rule)


def evaluate_policy_pack(observations, rules):
    """Evaluate policies without inventing missing observations."""

    facts = _facts(observations)
    policies = _rules(rules)

    return tuple(
        _evaluation(facts, policies[policy_id])
        for policy_id in sorted(policies)
    )


@dataclass(frozen=True)
class PolicyVersionChange:
    policy_id: str
    before_version: str
    after_version: str
    before_status: PolicyStatus
    after_status: PolicyStatus
    version_changed: bool
    expected_value_changed: bool
    outcome_changed: bool


def compare_policy_packs(
    observations,
    before_rules,
    after_rules,
):
    """Re-evaluate identical facts under two policy versions.

    Changes are policy outcomes, not machine changes.
    """

    facts = _facts(observations)
    before = _rules(before_rules)
    after = _rules(after_rules)

    if before.keys() != after.keys():
        raise ValueError(
            "Policy IDs differ between packs"
        )

    changes = []

    for policy_id in sorted(before):
        old = before[policy_id]
        new = after[policy_id]

        old_identity = (
            old.check_id,
            old.fact_id,
            old.scope,
        )

        new_identity = (
            new.check_id,
            new.fact_id,
            new.scope,
        )

        if old_identity != new_identity:
            raise ValueError(
                "Policy fact identity changed"
            )

        old_version = tuple(
            int(part) for part in old.version.split(".")
        )

        new_version = tuple(
            int(part) for part in new.version.split(".")
        )

        if new_version < old_version:
            raise ValueError(
                "Policy version downgrade"
            )

        changed_expected = (
            type(old.expected_value)
            is not type(new.expected_value)
            or old.expected_value != new.expected_value
        )

        if changed_expected and new_version == old_version:
            raise ValueError(
                "Policy rule changed without version bump"
            )

        old_result = _evaluation(facts, old)
        new_result = _evaluation(facts, new)

        changes.append(
            PolicyVersionChange(
                policy_id=policy_id,
                before_version=old.version,
                after_version=new.version,
                before_status=old_result.status,
                after_status=new_result.status,
                version_changed=new_version != old_version,
                expected_value_changed=changed_expected,
                outcome_changed=(
                    old_result.status != new_result.status
                ),
            )
        )

    return tuple(changes)
