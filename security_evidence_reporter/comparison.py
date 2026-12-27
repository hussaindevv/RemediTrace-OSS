
"""Compare findings from two saved security assessments."""

from datetime import datetime, timezone

from security_evidence_reporter.validation import validate_assessment


def _same_evidence(left, right):
    """Compare JSON values without Python's bool/int or int/float coercion."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_evidence(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _same_evidence(a, b) for a, b in zip(left, right)
        )
    return left == right


def compare_assessments(before: dict, after: dict) -> dict:
    """Validate and compare two chronological assessments."""

    # Validate both assessments before comparing them.
    validate_assessment(before)
    validate_assessment(after)

    if before["assessment_id"] == after["assessment_id"]:
        raise ValueError("Choose two different assessments")

    # Check reported metadata, not authenticated physical machine identity.
    before_system = before["system"]
    after_system = after["system"]

    for field in ("hostname", "os"):
        if before_system[field] != after_system[field]:
            raise ValueError(
                f"Cannot compare assessments: system {field} does not match."
            )

    # Optional legacy metadata is not an authenticated machine identifier.
    # Reject contradictions when both assessments report an architecture.
    architectures = [system.get("architecture") for system in (before_system, after_system)]
    if all(isinstance(value, str) and value.strip() for value in architectures):
        if architectures[0] != architectures[1]:
            raise ValueError("Cannot compare assessments: system architecture does not match.")

    # Convert timestamps into timezone-aware datetime objects.
    before_time = datetime.fromisoformat(
        before["created_at"]
    ).astimezone(timezone.utc)

    after_time = datetime.fromisoformat(
        after["created_at"]
    ).astimezone(timezone.utc)

    # The after assessment must be newer.
    if before_time >= after_time:
        raise ValueError(
            "Cannot compare assessments: the before assessment "
            "must be older than the after assessment."
        )

    # Index findings using their unique check IDs.
    before_findings = {
        finding["check_id"]: finding
        for finding in before["findings"]
    }

    after_findings = {
        finding["check_id"]: finding
        for finding in after["findings"]
    }

    all_check_ids = sorted(
        set(before_findings) | set(after_findings)
    )

    changes = []

    for check_id in all_check_ids:
        old = before_findings.get(check_id)
        new = after_findings.get(check_id)

        old_status = old["status"] if old else None
        new_status = new["status"] if new else None

        if old is None:
            change_type = "added"
        elif new is None:
            change_type = "removed"
        elif old_status != new_status:
            change_type = "status_changed"
        elif not _same_evidence(old.get("evidence"), new.get("evidence")):
            change_type = "evidence_changed"
        else:
            change_type = "unchanged"

        changes.append({
            "check_id": check_id,
            "before_status": old_status,
            "after_status": new_status,
            "change_type": change_type,
            "before_evidence": (
                old.get("evidence") if old else None
            ),
            "after_evidence": (
                new.get("evidence") if new else None
            ),
        })

    return {
        "before_assessment_id": before["assessment_id"],
        "after_assessment_id": after["assessment_id"],
        "changes": changes,
    }
