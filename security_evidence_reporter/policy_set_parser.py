"""Shared headless parser for desktop-compatible policy sets."""

from security_evidence_reporter.generated_policy import generated_rule
from security_evidence_reporter.policy_timeline_cli import FACT_IDS
from security_evidence_reporter.policy_timeline_cli import parse_expected


def parse_gui_policy_set(text):
    """Parse up to six explicitly supplied policy expectations."""
    if not isinstance(text, str) or len(text) > 1200:
        raise ValueError("Invalid policy set size")

    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip()
    ]

    if not 1 <= len(lines) <= 6:
        raise ValueError("Provide between one and six policies")

    rules = []
    seen = set()

    for line in lines:
        if len(line) > 180 or line.count("=") != 1:
            raise ValueError("Expected check_id=value")

        check_id, raw_value = (
            part.strip() for part in line.split("=", 1)
        )

        if check_id not in FACT_IDS:
            raise ValueError("Unknown security check")

        if check_id in seen:
            raise ValueError("Duplicate security check")

        if not raw_value:
            raise ValueError("Empty expected value")

        seen.add(check_id)

        rules.append(
            generated_rule(
                check_id=check_id,
                fact_id=FACT_IDS[check_id],
                scope="limited_legacy_scan",
                expected_value=parse_expected(
                    check_id, raw_value
                ),
            )
        )

    return rules
