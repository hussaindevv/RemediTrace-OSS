"""Shared input guidance for live scanner policies."""

from security_evidence_reporter.scanner_policy_preview import (
    _ALLOWED_STRINGS,
    _TYPES,
    _check_rules,
)


class LiveExpectationError(ValueError):
    """A safe, user-facing live policy validation error."""


def accepted_expectation(check_id):
    """Describe the existing scanner's accepted expectation values."""
    if check_id not in _TYPES:
        raise LiveExpectationError("Unsupported policy check")

    if check_id in _ALLOWED_STRINGS:
        return ", ".join(_ALLOWED_STRINGS[check_id])

    expected_type = _TYPES[check_id]

    if expected_type is bool:
        return (
            "true, false (positive activation evidence only; "
            "false can FAIL but cannot PASS; absence is not established)"
        )

    if expected_type is int:
        return "integer from 0 to 100000"

    raise LiveExpectationError("Unsupported expectation type")


def policy_expectation_help():
    """Generate input guidance from the scanner's supported types."""
    lines = ["Accepted live policy expectations:"]

    for check_id in sorted(_TYPES):
        lines.append(
            f"{check_id}: {accepted_expectation(check_id)}"
        )

    return "\n".join(lines)


def validate_live_rules(rules):
    """Use existing scanner validation before starting collection."""
    if not isinstance(rules, (list, tuple)):
        raise LiveExpectationError("Expected a policy list")

    if not 1 <= len(rules) <= 6:
        raise LiveExpectationError("Provide one to six rules")

    seen_ids = set()
    seen_checks = set()
    for rule in rules:
        try:
            _check_rules([rule])
        except (TypeError, ValueError):
            check_id = getattr(rule, "check_id", None)

            if isinstance(check_id, str) and check_id in _TYPES:
                raise LiveExpectationError(
                    f"Invalid live policy for {check_id}. "
                    f"Accepted expectation: "
                    f"{accepted_expectation(check_id)}"
                ) from None

            raise LiveExpectationError(
                "Invalid or unsupported live policy rule"
            ) from None

        if rule.policy_id in seen_ids or rule.check_id in seen_checks:
            raise LiveExpectationError("Duplicate policy ID or check")
        seen_ids.add(rule.policy_id)
        seen_checks.add(rule.check_id)
