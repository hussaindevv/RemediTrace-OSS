"""Conservative bridge from legacy scanner evidence to typed facts.

Does not modify the original assessment or its schema.
Only explicit, narrowly understood evidence is converted.
No verdict is inferred from legacy PASS/WARNING/UNKNOWN.
"""

from dataclasses import dataclass

from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.fact_policy import (
    FactState,
    Observation,
)
from security_evidence_reporter.validation import validate_assessment


FACT_IDS = {
    "linux.firewalld.service": "firewalld_service_state",
    "linux.disk.luks_presence": "luks_device_count",
    "linux.ssh.server_state": "ssh_unit_activation_observed",
    "linux.selinux.enforcement": "selinux_mode",
    "linux.firewalld.runtime_zones": "active_zone_count",
    "linux.ssh.exposure_configuration": "ssh_activation_observed",
}

SSH_UNITS = (
    "sshd.service",
    "ssh.service",
    "sshd.socket",
    "ssh.socket",
)


@dataclass(frozen=True)
class TypedCapture:
    legacy_assessment: dict
    observations: tuple[Observation, ...]


def _count(value):
    """Accept only small, explicit nonnegative decimal counts."""
    if (
        type(value) is str
        and value.isascii()
        and value.isdecimal()
        and len(value) <= 6
    ):
        number = int(value)
        if number <= 100000:
            return number
    return None


def _ssh_positive(evidence, *, exposure=False):
    """Accept only positive activation; verify new structured unit evidence.

    Old evidence lacks LoadState metadata and remains readable under its
    original limited observation contract. Neither format proves absence.
    """
    structured = any(
        f"unit.{unit}.{field}" in evidence
        for unit in SSH_UNITS
        for field in ("load_state", "active_state", "sub_state")
    )
    if exposure and evidence.get("activation_reported") != "yes":
        return None
    if not structured:
        if exposure or any(evidence.get(f"unit.{unit}") == "active" for unit in SSH_UNITS):
            return True
        return None

    for unit in SSH_UNITS:
        key = f"unit.{unit}"
        sub = evidence.get(f"{key}.sub_state")
        if (
            evidence.get(key) == "active"
            and evidence.get(f"{key}.returncode") == "0"
            and evidence.get(f"{key}.load_state") in ("loaded", "masked")
            and evidence.get(f"{key}.active_state") == "active"
            and type(sub) is str and 0 < len(sub) <= 80
            and sub.isascii() and all(c.isalnum() or c == "-" for c in sub)
            and f"{key}.reason" not in evidence
        ):
            return True
    return None


def _extract(check_id, evidence):
    """Return a narrowly supported value or None."""

    if check_id == "linux.firewalld.service":
        value = evidence.get("state")

        # New scans explicitly record LoadState when inactive/failed.
        # Missing or unverified units must not match an inactive
        # policy expectation. Old records remain readable.
        if (
            value in ("inactive", "failed")
            and evidence.get("load_state")
            in ("not-found", "unavailable")
        ):
            return None

        if value == "active":
            return value if evidence.get("state_return_code", "0") == "0" else None
        if value in ("inactive", "failed"):
            if "state_return_code" in evidence and (
                evidence["state_return_code"] != "3"
                or evidence.get("load_state") not in ("loaded", "masked")
            ):
                return None
            return value

    elif check_id == "linux.disk.luks_presence":
        return _count(evidence.get("luks_device_count"))

    elif check_id == "linux.ssh.server_state":
        return _ssh_positive(evidence)

    elif check_id == "linux.selinux.enforcement":
        value = evidence.get("mode")
        if value in ("enforcing", "permissive", "disabled"):
            return value

    elif check_id == "linux.firewalld.runtime_zones":
        if (evidence.get("zone_count_query") == "completed"
                or evidence.get("inspection") == "completed"):
            return _count(evidence.get("active_zone_count"))

    elif check_id == "linux.ssh.exposure_configuration":
        return _ssh_positive(evidence, exposure=True)

    return None


def observations_from_assessment(assessment):
    """Convert validated legacy evidence without rescanning."""

    validate_assessment(assessment)

    observations = []

    for finding in assessment["findings"]:
        check_id = finding["check_id"]

        if check_id not in FACT_IDS:
            continue

        value = _extract(check_id, finding["evidence"])

        observations.append(
            Observation(
                check_id=check_id,
                fact_id=FACT_IDS[check_id],
                scope="limited_legacy_scan",
                state=(
                    FactState.UNAVAILABLE
                    if value is None
                    else FactState.OBSERVED
                ),
                value=value,
                source="legacy_finding_evidence",
                privilege="none",
                # Snapshot timestamp, not an exact command time.
                collected_at=assessment["created_at"],
            )
        )

    return tuple(observations)


def capture_live():
    """Execute the existing six-check assessment once.

    No assessment is saved by this function.
    """
    assessment = create_assessment()

    return TypedCapture(
        legacy_assessment=assessment,
        observations=observations_from_assessment(assessment),
    )


def main():
    capture = capture_live()

    print("RemediTrace — Live Typed Scanner Evidence")
    print("----------------------------------------")
    print("Legacy schema: unchanged (version 1)")

    for fact in capture.observations:
        value = (
            repr(fact.value)
            if fact.state is FactState.OBSERVED
            else "not established"
        )

        print(
            fact.check_id
            + ": "
            + fact.fact_id
            + " = "
            + value
        )

    print("No security verdicts generated by this bridge.")
    print("No assessment files saved or uploaded.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
