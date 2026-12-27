"""Typed facts and versioned policy evaluation.

Phase 3 prototype. No system commands, writes or uploads.
Not yet integrated into production assessments.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import re


_ID = re.compile(r"[a-z][a-z0-9_.-]{2,95}\Z")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")


class FactState(str, Enum):
    OBSERVED = "observed"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class PolicyStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_EVALUATED = "not_evaluated"


def _identifier(value, field):
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise ValueError(f"Invalid {field} identifier")


def _scalar(value):
    return type(value) in (bool, int, str)


@dataclass(frozen=True)
class Observation:
    check_id: str
    fact_id: str
    scope: str
    state: FactState
    value: bool | int | str | None
    source: str
    privilege: str
    collected_at: str
    error_code: str | None = None

    def __post_init__(self):
        for field in ("check_id", "fact_id", "scope", "source"):
            _identifier(getattr(self, field), field)

        if self.privilege not in ("user", "elevated", "none"):
            raise ValueError("Invalid privilege metadata")

        try:
            state = FactState(self.state)
        except (ValueError, TypeError) as exc:
            raise ValueError("Invalid observation state") from exc

        object.__setattr__(self, "state", state)

        if not isinstance(self.collected_at, str):
            raise ValueError("Missing collection timestamp")

        try:
            instant = datetime.fromisoformat(
                self.collected_at.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError("Invalid collection timestamp") from exc

        if instant.tzinfo is None or instant.utcoffset() is None:
            raise ValueError("Collection timestamp must have timezone")

        if state is FactState.OBSERVED:
            if not _scalar(self.value) or self.error_code is not None:
                raise ValueError(
                    "Observed fact needs a typed value without error"
                )
        elif self.value is not None:
            raise ValueError("Unavailable fact cannot carry a value")

        if self.error_code is not None:
            _identifier(self.error_code, "error_code")

        if state is FactState.ERROR and self.error_code is None:
            raise ValueError("Error observations require an error code")


@dataclass(frozen=True)
class PolicyRule:
    policy_id: str
    version: str
    check_id: str
    fact_id: str
    scope: str
    expected_value: bool | int | str

    def __post_init__(self):
        for field in ("policy_id", "check_id", "fact_id", "scope"):
            _identifier(getattr(self, field), field)

        if (
            not isinstance(self.version, str)
            or not _VERSION.fullmatch(self.version)
        ):
            raise ValueError("Policy version must be major.minor.patch")

        if not _scalar(self.expected_value):
            raise ValueError(
                "Expected value must be bool, int, or str"
            )


@dataclass(frozen=True)
class PolicyEvaluation:
    policy_id: str
    version: str
    status: PolicyStatus
    reason: str


def evaluate_policy(
    observation: Observation,
    rule: PolicyRule,
) -> PolicyEvaluation:
    """Evaluate a versioned equality rule without running commands."""

    if (
        not isinstance(observation, Observation)
        or not isinstance(rule, PolicyRule)
    ):
        raise TypeError("Expected Observation and PolicyRule")

    observed_identity = (
        observation.check_id,
        observation.fact_id,
        observation.scope,
    )

    expected_identity = (
        rule.check_id,
        rule.fact_id,
        rule.scope,
    )

    if observed_identity != expected_identity:
        status = PolicyStatus.NOT_EVALUATED
        reason = "fact_identity_mismatch"

    elif observation.state is not FactState.OBSERVED:
        status = PolicyStatus.NOT_EVALUATED
        reason = "fact_not_observed"

    elif type(observation.value) is not type(rule.expected_value):
        status = PolicyStatus.NOT_EVALUATED
        reason = "fact_type_mismatch"

    elif observation.value == rule.expected_value:
        status = PolicyStatus.PASS
        reason = "expected_value_observed"

    else:
        status = PolicyStatus.FAIL
        reason = "different_value_observed"

    return PolicyEvaluation(
        policy_id=rule.policy_id,
        version=rule.version,
        status=status,
        reason=reason,
    )
