"""Compare validated Linux command visibility reports.

Read-only. No scanners, uploads, or security verdicts.
"""

import argparse
import json

from security_evidence_reporter.compatibility_report_import import (
    load_report,
    parse_report,
)
from security_evidence_reporter.compatibility_smoke import (
    live_smoke_report,
)


def _validated(report):
    raw = json.dumps(
        report,
        allow_nan=False,
    ).encode("utf-8")
    return parse_report(raw)


def _visible_count(report):
    return sum(
        entry["visibility"] == "visible"
        for row in report["checks"]
        for entry in row["commands"]
    )


def _observation_count(report):
    return sum(
        len(row["commands"])
        for row in report["checks"]
    )


def compare_reports(local, external):
    """Compare observations, not security or support levels."""

    local = _validated(local)
    external = _validated(external)

    differences = []

    for first, second in zip(
        local["checks"],
        external["checks"],
    ):
        changed = []

        for left, right in zip(
            first["commands"],
            second["commands"],
        ):
            if left["visibility"] != right["visibility"]:
                changed.append(left["name"])

        differences.append({
            "check_id": first["check_id"],
            "local_status": first["status"],
            "external_status": second["status"],
            "changed_command_names": changed,
            "external_not_found": [
                entry["name"]
                for entry in second["commands"]
                if entry["visibility"] == "not_found"
            ],
        })

    missing = [
        command["name"]
        for row in external["checks"]
        for command in row["commands"]
        if command["visibility"] == "not_found"
    ]

    review_checks = [
        row["check_id"]
        for row in external["checks"]
        if row["status"] != "all_visible"
    ]

    return {
        "report_type": "remeditrace.visibility_comparison",
        "schema_version": 1,
        "local_distribution": local["distribution"]["id"],
        "external_distribution": external["distribution"]["id"],
        "local_visible": _visible_count(local),
        "external_visible": _visible_count(external),
        "total_observations": _observation_count(local),
        "external_missing_observations": len(missing),
        "external_distinct_missing_commands": sorted(set(missing)),
        "external_checks_requiring_review": review_checks,
        "checks": differences,
        "compatibility_status": "not_evaluated",
        "authenticity": "not_verified",
        "security_assessment": "not_performed",
    }


def format_comparison(result):
    lines = [
        "RemediTrace Cross-Linux Visibility Comparison",
        "------------------------------------------",
        "Local distribution: "
        + result["local_distribution"],
        "External reported distribution: "
        + result["external_distribution"],
        "",
        "Local visible: "
        + str(result["local_visible"])
        + "/"
        + str(result["total_observations"]),
        "External visible: "
        + str(result["external_visible"])
        + "/"
        + str(result["total_observations"]),
        "",
        "Missing dependency observations: "
        + str(result["external_missing_observations"]),
        "Distinct missing commands: "
        + (
            ", ".join(result["external_distinct_missing_commands"])
            or "none"
        ),
        "Checks needing portability review: "
        + str(len(result["external_checks_requiring_review"])),
        "",
        "PER-CHECK OBSERVATIONS",
    ]

    for row in result["checks"]:
        lines.append("")
        lines.append(row["check_id"])
        lines.append(
            "  Local: " + row["local_status"]
        )
        lines.append(
            "  External: " + row["external_status"]
        )
        lines.append(
            "  Different visibility: "
            + (
                ", ".join(row["changed_command_names"])
                or "none"
            )
        )
        lines.append(
            "  External PATH not found: "
            + (
                ", ".join(row["external_not_found"])
                or "none"
            )
        )

    lines.extend((
        "",
        "IMPORTANT LIMITATIONS",
        "A missing PATH command is not proof of absence.",
        "A difference is not a vulnerability.",
        "Compatibility: NOT EVALUATED",
        "Report authenticity: NOT VERIFIED",
        "Security assessment: NOT PERFORMED",
        "No files modified, saved or uploaded.",
    ))

    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Compare local dependency visibility against "
            "one validated external JSON report."
        )
    )

    parser.add_argument(
        "report",
        help="Existing external compatibility JSON report",
    )

    args = parser.parse_args(argv)

    try:
        external = load_report(args.report)
        local = live_smoke_report()
        comparison = compare_reports(local, external)
    except (OSError, ValueError) as exc:
        parser.error(
            "Comparison failed ("
            + type(exc).__name__
            + "). Verify report and permissions."
        )

    print(format_comparison(comparison))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
