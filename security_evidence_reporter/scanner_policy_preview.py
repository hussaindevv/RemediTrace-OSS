"""Opt-in versioned policy preview for real scanner evidence.

No default security baseline or automatic security verdict.
Legacy scan results and schema remain unchanged.
Input assessments must be trusted or independently verified.
"""

from dataclasses import dataclass

from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.fact_policy import PolicyRule
from security_evidence_reporter.policy_pack import evaluate_policy_pack
from security_evidence_reporter.scanner_fact_bridge import (
    FACT_IDS,
    observations_from_assessment,
)


_SCOPE = "limited_legacy_scan"

_TYPES = {
    "linux.firewalld.service": str,
    "linux.disk.luks_presence": int,
    "linux.ssh.server_state": bool,
    "linux.selinux.enforcement": str,
    "linux.firewalld.runtime_zones": int,
    "linux.ssh.exposure_configuration": bool,
}

_ALLOWED_STRINGS = {
    "linux.firewalld.service": (
        "active", "inactive", "failed",
    ),
    "linux.selinux.enforcement": (
        "enforcing", "permissive", "disabled",
    ),
}


@dataclass(frozen=True)
class ScannerPolicyPreview:
    schema_version: int
    observations: tuple
    evaluations: tuple


def _check_rules(rules):
    if not isinstance(rules, (tuple, list)):
        raise TypeError("Rules must be a list or tuple")

    seen = set()
    for rule in rules:
        if not isinstance(rule, PolicyRule):
            raise TypeError("Expected versioned PolicyRule")

        if rule.policy_id in seen:
            raise ValueError("Duplicate policy ID")
        seen.add(rule.policy_id)

        if rule.check_id not in _TYPES:
            raise ValueError("Unsupported scanner policy target")

        if rule.fact_id != FACT_IDS[rule.check_id]:
            raise ValueError("Scanner fact identity mismatch")

        if rule.scope != _SCOPE:
            raise ValueError("Scanner fact scope mismatch")

        expected_type = _TYPES[rule.check_id]

        if type(rule.expected_value) is not expected_type:
            raise ValueError("Invalid scanner policy value type")

        if rule.check_id in _ALLOWED_STRINGS:
            if (
                rule.expected_value
                not in _ALLOWED_STRINGS[rule.check_id]
            ):
                raise ValueError(
                    "Unsupported scanner policy value"
                )

        if expected_type is int:
            if not 0 <= rule.expected_value <= 100000:
                raise ValueError(
                    "Scanner count expectation out of range"
                )


def evaluate_assessment_preview(assessment, rules):
    """Evaluate typed facts without changing legacy findings.

    The assessment must come from a trusted in-memory scan
    or a separate verified evidence-loading workflow.
    This function does not authenticate supplied data.
    """

    _check_rules(rules)

    observations = observations_from_assessment(assessment)

    evaluations = evaluate_policy_pack(
        observations,
        rules,
    )

    return ScannerPolicyPreview(
        schema_version=assessment["schema_version"],
        observations=observations,
        evaluations=evaluations,
    )


def capture_live_preview(rules):
    """Run existing read-only scanners exactly once."""
    _check_rules(rules)

    return evaluate_assessment_preview(
        create_assessment(),
        rules,
    )
