"""Bridge read-only Linux PATH diagnostics to typed observations.

Capability observations are not security assessments.
No external commands, security changes, or uploads.
Existing schema_version 1 assessments remain unchanged.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import json

from security_evidence_reporter.compatibility_report_import import (
    parse_report,
)
from security_evidence_reporter.compatibility_smoke import (
    live_smoke_report,
)
from security_evidence_reporter.fact_policy import (
    FactState,
    Observation,
    PolicyRule,
)
from security_evidence_reporter.policy_pack import (
    evaluate_policy_pack,
)


SCOPE = "local_process_path"
SOURCE = "python_path_lookup"


@dataclass(frozen=True)
class CapabilitySnapshot:
    observations: tuple[Observation, ...]
    compatibility_status: str = "not_evaluated"
    authenticity: str = "not_verified"
    security_assessment: str = "not_performed"


def snapshot_from_report(report, *, collected_at=None):
    """Convert validated command visibility into typed facts."""

    raw = json.dumps(
        report,
        allow_nan=False,
    ).encode("utf-8")

    validated = parse_report(raw)

    if validated["platform"] != "Linux":
        raise ValueError("Linux capability report required")

    timestamp = (
        collected_at
        if collected_at is not None
        else datetime.now(timezone.utc).isoformat()
    )

    observations = []
    identities = set()

    for check in validated["checks"]:
        for command in check["commands"]:
            visibility = command["visibility"]

            if visibility == "visible":
                state = FactState.OBSERVED
                value = True

            elif visibility == "not_found":
                state = FactState.OBSERVED
                value = False

            elif visibility == "not_checked":
                state = FactState.UNAVAILABLE
                value = None

            else:
                raise ValueError("Unsupported visibility state")

            observation = Observation(
                check_id=check["check_id"],
                fact_id="command." + command["name"],
                scope=SCOPE,
                state=state,
                value=value,
                source=SOURCE,
                privilege="user",
                collected_at=timestamp,
            )

            identity = (
                observation.check_id,
                observation.fact_id,
                observation.scope,
            )

            if identity in identities:
                raise ValueError(
                    "Duplicate capability observation identity"
                )

            identities.add(identity)
            observations.append(observation)

    return CapabilitySnapshot(
        observations=tuple(observations),
    )


def capture_live_snapshot():
    """Capture live PATH visibility without running scanners."""
    return snapshot_from_report(live_smoke_report())


def evaluate_capability_rules(snapshot, rules):
    """Evaluate capability expectations, never security posture."""

    if not isinstance(snapshot, CapabilitySnapshot):
        raise TypeError("Expected CapabilitySnapshot")

    if not isinstance(rules, (tuple, list)):
        raise TypeError("Expected policy rule list or tuple")

    for rule in rules:
        if not isinstance(rule, PolicyRule):
            raise TypeError("Expected typed PolicyRule")

        if rule.scope != SCOPE:
            raise ValueError(
                "Only local PATH capability rules are supported"
            )

        if not rule.fact_id.startswith("command."):
            raise ValueError(
                "Only command visibility facts are supported"
            )

        if type(rule.expected_value) is not bool:
            raise ValueError(
                "Capability expectations must be boolean"
            )

    return evaluate_policy_pack(
        snapshot.observations,
        rules,
    )


def summarize_snapshot(snapshot):
    if not isinstance(snapshot, CapabilitySnapshot):
        raise TypeError("Expected CapabilitySnapshot")

    visible = sum(
        fact.state is FactState.OBSERVED
        and fact.value is True
        for fact in snapshot.observations
    )

    missing = sum(
        fact.state is FactState.OBSERVED
        and fact.value is False
        for fact in snapshot.observations
    )

    unobserved = sum(
        fact.state is FactState.UNAVAILABLE
        for fact in snapshot.observations
    )

    return "\n".join((
        "RemediTrace Live Typed Capability Observations",
        "-------------------------------------------",
        "Typed observations: "
        + str(len(snapshot.observations)),
        "Visible command observations: " + str(visible),
        "Not-found command observations: " + str(missing),
        "Unavailable observations: " + str(unobserved),
        "Compatibility: NOT EVALUATED",
        "Authenticity: NOT VERIFIED",
        "Security assessment: NOT PERFORMED",
        "No assessment files saved or modified.",
        "No external commands executed or data uploaded.",
        "PATH visibility is not proof of security or support.",
    ))


def main():
    snapshot = capture_live_snapshot()
    print(summarize_snapshot(snapshot))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
