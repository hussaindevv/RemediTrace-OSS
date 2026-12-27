"""Typed security facts and versioned policy decisions.

This module is additive. It does not modify existing assessments.
"""

from dataclasses import dataclass
from math import isfinite


SCALAR_TYPES = (str, int, float, bool, type(None))
POLICY_STATUSES = {"pass", "fail", "unknown"}


@dataclass(frozen=True)
class Observation:
    check_id: str
    key: str
    value: str | int | float | bool | None
    source: str
    scope: str

    def __post_init__(self):
        for field in ("check_id", "key", "source", "scope"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be nonempty text")

        if type(self.value) not in SCALAR_TYPES:
            raise ValueError("Observation must contain a scalar value")

        if type(self.value) is float and not isfinite(self.value):
            raise ValueError("Non-finite observation value")

    def to_dict(self):
        value_type = (
            "null" if self.value is None
            else type(self.value).__name__
        )
        return {
            "check_id": self.check_id,
            "key": self.key,
            "value": self.value,
            "value_type": value_type,
            "source": self.source,
            "scope": self.scope,
        }


@dataclass(frozen=True)
class PolicyVerdict:
    policy_id: str
    policy_version: int
    check_id: str
    observation_key: str
    status: str
    rationale: str

    def __post_init__(self):
        if not self.policy_id.strip():
            raise ValueError("Policy ID is required")
        if type(self.policy_version) is not int or self.policy_version < 1:
            raise ValueError("Invalid policy version")
        if self.status not in POLICY_STATUSES:
            raise ValueError("Invalid policy status")


def evaluate_expected_value(
    observation: Observation,
    expected_value,
    *,
    policy_id: str,
    policy_version: int,
):
    """Evaluate one fact against an explicitly versioned expectation."""

    if not isinstance(observation, Observation):
        raise TypeError("Expected an Observation")

    if type(expected_value) not in SCALAR_TYPES:
        raise ValueError("Unsupported expected value")

    if observation.value is None:
        status = "unknown"
        rationale = "Required fact was not observed."
    elif (
        type(observation.value) is type(expected_value)
        and observation.value == expected_value
    ):
        status = "pass"
        rationale = "Observed value matches this policy expectation."
    else:
        status = "fail"
        rationale = "Observed value differs from this policy expectation."

    return PolicyVerdict(
        policy_id=policy_id,
        policy_version=policy_version,
        check_id=observation.check_id,
        observation_key=observation.key,
        status=status,
        rationale=rationale,
    )


def _index_observations(items):
    result = {}

    for item in items:
        if not isinstance(item, Observation):
            raise TypeError("Expected Observation objects")

        identity = (item.check_id, item.key)

        if identity in result:
            raise ValueError(f"Duplicate observation: {identity}")

        result[identity] = item

    return result


def compare_observations(before, after):
    """Compare facts without claiming security improvement."""

    previous = _index_observations(before)
    current = _index_observations(after)
    changes = []

    for identity in sorted(set(previous) | set(current)):
        old = previous.get(identity)
        new = current.get(identity)

        if old is None:
            change_type = "added"
        elif new is None:
            change_type = "removed"
        elif (
            type(old.value) is not type(new.value)
            or old.value != new.value
        ):
            change_type = "changed"
        else:
            change_type = "unchanged"

        changes.append({
            "check_id": identity[0],
            "key": identity[1],
            "change_type": change_type,
            "before_value": old.value if old else None,
            "after_value": new.value if new else None,
            "provenance_changed": (
                old is not None
                and new is not None
                and (old.source, old.scope) != (new.source, new.scope)
            ),
        })

    return changes
