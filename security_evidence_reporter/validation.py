
"""Validation utilities for saved security assessments."""

from datetime import datetime, timezone
import json


VALID_STATUSES = {
    "pass",
    "fail",
    "warning",
    "unknown",
    "not_applicable",
}


def validate_assessment(assessment: dict) -> None:
    """Reject malformed assessment structures."""

    if not isinstance(assessment, dict):
        raise ValueError("Assessment must be a JSON object.")

    required_fields = {
        "schema_version",
        "assessment_id",
        "created_at",
        "system",
        "findings",
    }

    missing = required_fields - assessment.keys()

    if missing:
        raise ValueError(
            f"Missing required assessment fields: {sorted(missing)}"
        )

    if type(assessment["schema_version"]) is not int or assessment["schema_version"] != 1:
        raise ValueError("Unsupported assessment schema version.")

    if not isinstance(assessment["assessment_id"], str) or not assessment["assessment_id"].strip():
        raise ValueError("Assessment ID must be a nonempty string.")

    if not isinstance(assessment["system"], dict):
        raise ValueError("System information must be an object.")

    for field in ("hostname", "os"):
        value = assessment["system"].get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Invalid system {field}.")

    if not isinstance(assessment["findings"], list):
        raise ValueError("Findings must be a list.")

    try:
        timestamp = datetime.fromisoformat(
            assessment["created_at"]
        )
    except (TypeError, ValueError):
        raise ValueError("Invalid assessment timestamp.") from None

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Assessment timestamp must include a timezone.")

    try:
        timestamp.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise ValueError("Assessment timestamp is outside the supported UTC range.") from None

    seen_ids = set()

    for finding in assessment["findings"]:
        if not isinstance(finding, dict):
            raise ValueError("Each finding must be an object.")

        check_id = finding.get("check_id")

        if not isinstance(check_id, str) or not check_id.strip():
            raise ValueError("Invalid check ID.")

        if check_id in seen_ids:
            raise ValueError(
                f"Duplicate check ID detected: {check_id}"
            )

        seen_ids.add(check_id)

        for field in ("title", "summary", "recommendation"):
            if field in finding and not isinstance(finding[field], str):
                raise ValueError(f"Invalid display field {field} for {check_id}")

        status = finding.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise ValueError(
                f"Invalid finding status for {check_id}"
            )

        if not isinstance(finding.get("evidence"), dict):
            raise ValueError(
                f"Invalid evidence for {check_id}"
            )


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate assessment JSON field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("Non-finite assessment JSON value")


def decode_strict_json(content: bytes):
    """Decode JSON without duplicate fields or non-finite numbers."""
    try:
        data = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
        # Also reject overflowed floats such as 1e999.
        json.dumps(data, allow_nan=False)
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError("Invalid strict JSON") from exc
    return data


def decode_assessment_json(content: bytes) -> dict:
    """Decode strict JSON and validate the legacy assessment schema."""
    try:
        data = decode_strict_json(content)
        validate_assessment(data)
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError("Invalid assessment JSON or schema") from exc
    return data
