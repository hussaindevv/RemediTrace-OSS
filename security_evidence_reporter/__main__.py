
"""Command-line interface for RemediTrace."""

import argparse
import sys
from uuid import uuid4
from pathlib import Path

from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.comparison import compare_assessments
from security_evidence_reporter.storage import save_assessment
from security_evidence_reporter.paths import (
    assessments_directory, reports_directory, legacy_assessments_directory,
)
from security_evidence_reporter.migration import migrate_legacy_assessments
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.policy_timeline_cli import main as policy_timeline_main
from security_evidence_reporter.live_policy_cli import main as live_policy_main
from security_evidence_reporter.live_policy_set_cli import main as live_policy_set_main
from security_evidence_reporter.live_policy_file_cli import main as live_policy_file_main
from security_evidence_reporter.report import generate_pdf
from security_evidence_reporter.shareable_report import (
    generate_shareable_pdf, generate_shareable_comparison_pdf,
)


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "policy-live-file":
        raise SystemExit(live_policy_file_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "policy-live-set":
        raise SystemExit(live_policy_set_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "policy-live":
        raise SystemExit(live_policy_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "policy-compare":
        raise SystemExit(policy_timeline_main(sys.argv[2:]))

    parser = argparse.ArgumentParser(
        description="RemediTrace - Proof Edition"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    subparsers.add_parser(
        "policy-compare",
        help="Compare verified historical policy outcomes"
    )

    subparsers.add_parser(
        "policy-live",
        help="Evaluate live Linux observations against a policy"
    )

    subparsers.add_parser(
        "policy-live-set",
        help="Evaluate multiple live Linux policies in one scan"
    )

    subparsers.add_parser(
        "policy-live-file",
        help="Evaluate a saved local policy set"
    )

    # SCAN COMMAND
    scan_parser = subparsers.add_parser(
        "scan",
        help="Run read-only security checks"
    )

    scan_parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional output folder (default: XDG RemediTrace user data)"
    )

    # COMPARE COMMAND
    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare two saved assessments"
    )

    compare_parser.add_argument("before", type=Path)
    compare_parser.add_argument("after", type=Path)

    # PDF REPORT COMMAND
    report_parser = subparsers.add_parser(
        "report",
        help="Generate a PDF security evidence report"
    )

    report_parser.add_argument(
        "assessment",
        type=Path,
        help="Path to a saved assessment JSON file"
    )

    report_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional PDF output path"
    )

    report_parser.add_argument("--shareable", action="store_true",
                               help="Export a limited summary; omit raw source details")
    share_compare = subparsers.add_parser("shareable-comparison", help="Export a limited before/after PDF")
    share_compare.add_argument("before", type=Path)
    share_compare.add_argument("after", type=Path)
    share_compare.add_argument("--output", type=Path, required=True)

    # STORAGE / OPTIONAL NON-DESTRUCTIVE MIGRATION
    storage_parser = subparsers.add_parser(
        "storage-status", help="Show new and legacy assessment locations"
    )
    migrate_parser = subparsers.add_parser(
        "migrate-storage", help="Preview or safely copy legacy assessments"
    )
    migrate_parser.add_argument("--from-dir", type=Path, default=None,
                                help="Legacy folder (default: project/assessments)")
    migrate_parser.add_argument("--apply", action="store_true",
                                help="Copy eligible evidence; never delete originals")

    args = parser.parse_args()

    # RUN SECURITY SCAN
    if args.command == "scan":
        assessment = create_assessment()

        try:
            path = save_assessment(
                assessment,
                args.output_dir if args.output_dir is not None else assessments_directory(create=True)
            )
        except OSError as exc:
            parser.error(f"Could not save assessment: {exc}")

        print(
            f"System: {assessment['system']['os']} / "
            f"{assessment['system']['release']}"
        )

        for finding in assessment["findings"]:
            print(
                f"[{finding['status'].upper()}] "
                f"{finding['title']}: "
                f"{finding['summary']}"
            )

        print(f"Assessment saved: {path.resolve()}")

    # COMPARE ASSESSMENTS
    elif args.command == "compare":
        try:
            before_saved = load_verified(args.before)
            after_saved = load_verified(args.after)

            result = compare_assessments(
                before_saved.assessment,
                after_saved.assessment
            )

        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(
                f"Could not compare assessments: {exc}"
            )

        if "missing" in (before_saved.fingerprint_status, after_saved.fingerprint_status):
            print("WARNING: Legacy assessment(s) lack SHA-256 fingerprints; "
                  "their prior integrity cannot be verified.")

        print("\nSECURITY ASSESSMENT COMPARISON")
        print("=" * 40)

        for change in result["changes"]:
            print(f"\nCheck: {change['check_id']}")
            print(f"Before: {change['before_status']}")
            print(f"After: {change['after_status']}")
            print(f"Change: {change['change_type']}")

        print("\nComparison complete.")

    # GENERATE PDF REPORT
    elif args.command == "report":
        try:
            loaded = load_verified(args.assessment)
            assessment = loaded.assessment

            if args.output is not None:
                output_path = args.output
            else:
                output_path = (
                    reports_directory(create=True)
                    / (f"shareable-{uuid4().hex}.pdf" if args.shareable else f"{args.assessment.stem}.pdf")
                )

            if args.shareable:
                pdf_path = generate_shareable_pdf(loaded, output_path)
            else:
                pdf_path = generate_pdf(assessment, output_path, source_snapshot=loaded)

        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(
                f"Could not generate PDF report: {exc}"
            )

        if loaded.fingerprint_status == "missing":
            print("WARNING: Legacy assessment lacks a SHA-256 fingerprint; "
                  "its prior integrity cannot be verified.")

        print("\nSECURITY EVIDENCE REPORT")
        print("=" * 40)
        print("PDF report generated successfully!")
        print(f"Saved to: {pdf_path.resolve()}")
        print("\nReport generation complete.")

    elif args.command == "shareable-comparison":
        try:
            before = load_verified(args.before)
            after = load_verified(args.after)
            pdf_path = generate_shareable_comparison_pdf(before, after, args.output)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(f"Could not generate shareable comparison: {exc}")
        print(f"Shareable comparison saved to: {pdf_path.resolve()}")
        print("Limited summary; review before sharing.")

    elif args.command == "storage-status":
        print(f"New assessment folder: {assessments_directory()}")
        print(f"New report folder: {reports_directory()}")
        print(f"Legacy project assessments: {legacy_assessments_directory()}")
        print("Older scans remain accessible in the desktop workbench; no files moved.")

    elif args.command == "migrate-storage":
        source = args.from_dir if args.from_dir is not None else legacy_assessments_directory()
        try:
            summary = migrate_legacy_assessments(source, apply=args.apply)
        except (OSError, ValueError) as exc:
            parser.error(f"Storage migration refused: {exc}")
        print("Migration applied (COPY ONLY)" if args.apply else "Migration preview (NO WRITES)")
        print(f"Legacy folder: {source}")
        print(f"New folder: {assessments_directory()}")
        print(f"Found: {summary.found}; eligible: {summary.eligible}; "
              f"copied: {summary.copied}; already present: {summary.already_present}; "
              f"conflicts: {summary.conflicts}; rejected: {summary.rejected}")
        print("Original evidence was not deleted or modified.")
        if summary.conflicts or summary.rejected:
            print("WARNING: Some files were not copied. Review and retain originals.")


if __name__ == "__main__":
    main()
