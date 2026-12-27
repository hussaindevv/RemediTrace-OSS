"""Read-only local compatibility smoke testing.

Measures command visibility only.

Does not prove distribution compatibility, security,
report authenticity, or scanner correctness.

Does not write files, execute commands, or upload data.
"""

import argparse
from collections import Counter

from security_evidence_reporter.compatibility_diagnostics import (
    diagnose_dependencies,
)
from security_evidence_reporter.compatibility_report import (
    build_report,
    render_json,
)
from security_evidence_reporter.compatibility_report_import import (
    parse_report,
)


def live_smoke_report(os_name=None):
    """Perform local diagnostics and validate export/import."""

    diagnostics = diagnose_dependencies(os_name)

    report = build_report(diagnostics)
    serialized = render_json(report)

    # Validate the actual JSON contract rather than
    # trusting the in-memory dictionary alone.
    return parse_report(serialized.encode("utf-8"))


def visibility_totals(report):
    """Count command visibility observations."""

    counter = Counter(
        command["visibility"]
        for row in report["checks"]
        for command in row["commands"]
    )

    return {
        "visible": counter["visible"],
        "not_found": counter["not_found"],
        "not_checked": counter["not_checked"],
    }


def summarize_report(report):
    """Produce a privacy-minimal human-readable summary."""

    totals = visibility_totals(report)
    distribution = report["distribution"]

    return "\n".join((
        "RemediTrace Local Compatibility Smoke Test",
        "-----------------------------------------",
        "Platform: " + report["platform"],
        "Distribution: " + distribution["id"],
        "Family hint: " + distribution["family_hint"],
        "Detection: " + distribution["detection_status"],
        "Registered checks: " + str(len(report["checks"])),
        "Visible commands: " + str(totals["visible"]),
        "Missing commands: " + str(totals["not_found"]),
        "Not checked: " + str(totals["not_checked"]),
        "Compatibility: " + report["compatibility_status"],
        "JSON export/import contract: PASSED",
        "Security assessment: NOT PERFORMED",
        "Report authenticity: NOT VERIFIED",
        "File saved: NO",
        "Data uploaded: NO",
        "",
        "IMPORTANT:",
        "Command visibility is not proof of functionality,",
        "distribution support, or system security.",
        "Review diagnostic information before sharing.",
    ))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Read-only local Linux dependency smoke test. "
            "Does not modify system settings or upload data."
        ),
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print schema-validated JSON to stdout.",
    )

    args = parser.parse_args(argv)
    report = live_smoke_report()

    if args.json:
        print(render_json(report))
    else:
        print(summarize_report(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
