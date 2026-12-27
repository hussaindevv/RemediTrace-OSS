"""Validated, conservative summaries of before/after security assessments.

The existing comparison engine remains the source of truth for check-ID changes.
This layer adds UI/report labels without assuming a scan proves overall security.
"""

from datetime import datetime, timezone

from security_evidence_reporter.comparison import compare_assessments
from security_evidence_reporter.validation import validate_assessment


STATUS_RANK = {"fail": 0, "warning": 1, "pass": 2}
DISPLAY_NAMES = {
    "improved": "IMPROVED",
    "regressed": "REGRESSED",
    "changed": "STATUS CHANGED",
    "evidence_changed": "EVIDENCE CHANGED",
    "added": "NEW CHECK",
    "removed": "REMOVED CHECK",
    "unchanged": "UNCHANGED",
}


def _parse_timestamp(value):
    """Convert ISO 8601 timestamps to UTC for reliable comparison."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Assessment timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)


def classify_change(change):
    """Classify a change without equating UNKNOWN/N/A with a security pass."""
    kind = change["change_type"]
    if kind == "added":
        return "added"
    if kind == "removed":
        return "removed"
    if kind == "evidence_changed":
        return "evidence_changed"
    if kind == "unchanged":
        return "unchanged"

    old = change["before_status"]
    new = change["after_status"]
    if old in STATUS_RANK and new in STATUS_RANK:
        if STATUS_RANK[new] > STATUS_RANK[old]:
            return "improved"
        if STATUS_RANK[new] < STATUS_RANK[old]:
            return "regressed"
    return "changed"


def build_comparison_summary(before: dict, after: dict) -> dict:
    """Validate, compare and summarize two assessments of the same host.

    Both inputs must be chronological. This operation does not edit either file
    or run security checks. Changes are evidence observations, not proof of a fix.
    """
    validate_assessment(before)
    validate_assessment(after)

    if before["assessment_id"] == after["assessment_id"]:
        raise ValueError("Choose two different assessments")
    for field in ("hostname", "os"):
        if before["system"][field] != after["system"][field]:
            raise ValueError(
                f"Assessments must have the same {field}. "
                "Cross-machine comparisons are not supported."
            )
    if _parse_timestamp(before["created_at"]) >= _parse_timestamp(after["created_at"]):
        raise ValueError("BEFORE must be older than AFTER. Swap your selections.")

    base = compare_assessments(before, after)
    before_by_id = {f["check_id"]: f for f in before["findings"]}
    after_by_id = {f["check_id"]: f for f in after["findings"]}
    counts = {category: 0 for category in DISPLAY_NAMES}
    enriched = []
    for change in base["changes"]:
        category = classify_change(change)
        counts[category] += 1
        check_id = change["check_id"]
        old_finding = before_by_id.get(check_id)
        new_finding = after_by_id.get(check_id)
        title_source = new_finding or old_finding
        enriched.append({
            **change,
            "category": category,
            "label": DISPLAY_NAMES[category],
            "title": title_source.get("title", check_id),
            "before_finding": old_finding,
            "after_finding": new_finding,
        })

    return {
        "before_assessment_id": before["assessment_id"],
        "after_assessment_id": after["assessment_id"],
        "hostname": before["system"]["hostname"],
        "os": before["system"]["os"],
        "before_created_at": before["created_at"],
        "after_created_at": after["created_at"],
        "counts": counts,
        "changes": enriched,
    }
