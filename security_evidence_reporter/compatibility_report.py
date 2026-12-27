"""Privacy-minimal, portable compatibility reports.

Only distribution identity and known command visibility
are exported. No assessment, host identity, command output,
executable path, or network request is included.
"""

import argparse
import json
import os
from pathlib import Path

from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
    diagnose_dependencies,
)


SCHEMA_VERSION = 1


def build_report(diagnostics=None) -> dict:
    """Build an allowlisted, non-sensitive report."""

    if diagnostics is None:
        diagnostics = diagnose_dependencies()

    rows = []
    observed_ids = []

    for item in diagnostics.check_diagnostics:
        required = CHECK_COMMANDS.get(item.check_id)

        if required is None or tuple(item.commands) != required:
            raise ValueError("Unexpected scanner dependency record")

        visible = tuple(item.visible_commands)
        missing = tuple(item.missing_commands)

        if item.status == "not_applicable":
            if diagnostics.os_name == "Linux" or visible or missing:
                raise ValueError("Inconsistent platform diagnostic")
            visibility = ["not_checked"] * len(required)
        else:
            if diagnostics.os_name != "Linux":
                raise ValueError("Non-Linux commands cannot be checked")

            expected_visible = tuple(
                command for command in required
                if command in visible
            )
            expected_missing = tuple(
                command for command in required
                if command not in visible
            )

            if (
                expected_visible != visible
                or expected_missing != missing
            ):
                raise ValueError("Inconsistent command visibility")

            if not missing:
                expected_status = "all_visible"
            elif not visible:
                expected_status = "none_visible"
            else:
                expected_status = "partial_visibility"

            if item.status != expected_status:
                raise ValueError("Inconsistent diagnostic status")

            visibility = [
                "visible" if command in visible else "not_found"
                for command in required
            ]

        observed_ids.append(item.check_id)
        rows.append({
            "check_id": item.check_id,
            "status": item.status,
            "commands": [
                {"name": name, "visibility": state}
                for name, state in zip(required, visibility)
            ],
        })

    expected_ids = [
        spec.check_id for spec in list_check_specs()
    ]

    if observed_ids != expected_ids:
        raise ValueError("Registry and report order differ")

    return {
        "report_type": "remeditrace.command_visibility",
        "schema_version": SCHEMA_VERSION,
        "scope": "local_command_visibility_only",
        "platform": (
            "Linux" if diagnostics.os_name == "Linux"
            else "non_linux"
        ),
        "distribution": {
            "id": diagnostics.distro_id,
            "family_hint": diagnostics.family_hint,
            "detection_status": diagnostics.detection_status,
        },
        "compatibility_status": "not_evaluated",
        "checks": rows,
        "limitations": (
            "PATH visibility does not prove command functionality, "
            "distribution compatibility, or system security."
        ),
    }


def render_json(report: dict) -> str:
    """Produce deterministic, readable JSON."""
    return json.dumps(
        report,
        indent=2,
        sort_keys=True,
        ensure_ascii=True,
    ) + "\n"


def save_private_report(destination, payload: str) -> Path:
    """Create a private file without overwriting existing data."""

    path = Path(destination).expanduser()

    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(payload)
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise

    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Export non-sensitive RemediTrace compatibility diagnostics."
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Create a new private JSON file; never overwrite.",
    )

    args = parser.parse_args(argv)
    payload = render_json(build_report())

    if args.output is None:
        print(payload, end="")
    else:
        try:
            path = save_private_report(args.output, payload)
        except OSError as exc:
            parser.error(
                "Could not create report: "
                + type(exc).__name__
                + ". Choose an existing directory and a new filename."
            )
        print("Saved private compatibility report:", path)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
