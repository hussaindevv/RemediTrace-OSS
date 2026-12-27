"""Privacy-minimal intake for external compatibility reports.

Validates existing local JSON files using the strict importer.

Does not establish authenticity, compatibility or security.
Does not modify reports, execute scanners, or upload data.
"""

import argparse
import json

from security_evidence_reporter.compatibility_report_import import (
    load_report,
)


MAX_REPORTS = 12

DISCLAIMER = (
    "Imported distribution IDs and command visibility are "
    "self-reported and not independently verified. "
    "No compatibility or security conclusion is established."
)


def summarize_report(report, number):
    """Create an allowlisted summary without source filenames."""

    counts = {
        "visible": 0,
        "not_found": 0,
        "not_checked": 0,
    }

    for row in report["checks"]:
        for entry in row["commands"]:
            counts[entry["visibility"]] += 1

    return {
        "report_number": number,
        "reported_platform": report["platform"],
        "reported_distribution": (
            report["distribution"]["id"]
        ),
        "reported_family_hint": (
            report["distribution"]["family_hint"]
        ),
        "distribution_detection": (
            report["distribution"]["detection_status"]
        ),
        "registered_checks": len(report["checks"]),
        "command_visibility": counts,
        "compatibility_status": "not_evaluated",
        "report_authenticity": "not_verified",
        "security_assessment": "not_performed_by_this_tool",
    }


def collect(paths):
    """Read only explicitly supplied reports."""

    if not isinstance(paths, (list, tuple)):
        raise ValueError("Expected a list of report paths.")

    if not 1 <= len(paths) <= MAX_REPORTS:
        raise ValueError(
            "Supply between 1 and 12 reports."
        )

    results = []

    for number, path in enumerate(paths, start=1):
        report = load_report(path)
        results.append(summarize_report(report, number))

    return results


def summary_payload(results):
    return {
        "report_type": "remeditrace.intake_summary",
        "schema_version": 1,
        "source_report_count": len(results),
        "reports": results,
        "interpretation": DISCLAIMER,
    }


def render_summary(results):
    """Display only allowlisted, non-identifying metadata."""

    lines = [
        "RemediTrace External Compatibility Report Intake",
        "---------------------------------------------",
        "Validated JSON structures: " + str(len(results)),
        "",
    ]

    for result in results:
        counts = result["command_visibility"]

        lines.extend((
            "Report #" + str(result["report_number"]),
            "  Reported distro: "
            + result["reported_distribution"],
            "  Family hint: "
            + result["reported_family_hint"],
            "  Checks: "
            + str(result["registered_checks"]),
            "  Visible: " + str(counts["visible"]),
            "  Not found: " + str(counts["not_found"]),
            "  Not checked: " + str(counts["not_checked"]),
            "  Compatibility: not_evaluated",
            "  Authenticity: NOT VERIFIED",
            "",
        ))

    lines.extend((
        "No security scanners were executed.",
        "No source reports were modified.",
        "No files were saved or uploaded by this tool.",
        "",
        DISCLAIMER,
    ))

    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Validate and compare local compatibility JSON "
            "reports without modifying or uploading them."
        ),
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print an allowlisted JSON summary.",
    )

    parser.add_argument(
        "reports",
        nargs="+",
        help="Existing compatibility JSON files.",
    )

    args = parser.parse_args(argv)

    try:
        results = collect(args.reports)
    except (OSError, ValueError) as exc:
        # Avoid displaying private filenames in an error.
        parser.error(
            "Report intake failed: "
            + type(exc).__name__
            + ". Check report format and file permissions."
        )

    if args.json:
        print(json.dumps(
            summary_payload(results),
            indent=2,
            sort_keys=True,
        ))
    else:
        print(render_summary(results))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
