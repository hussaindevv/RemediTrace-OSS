"""Bounded, strict validation of externally supplied compatibility reports.

A valid structure does not establish authorship, authenticity,
correctness of observations, or compatibility.
"""

import argparse
import errno
import json
import os
from pathlib import Path
import re
import stat

from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.compatibility_diagnostics import CHECK_COMMANDS


MAX_BYTES = 65536
LIMITATIONS = (
    "PATH visibility does not prove command functionality, "
    "distribution compatibility, or system security."
)
ROOT_KEYS = {
    "report_type", "schema_version", "scope", "platform",
    "distribution", "compatibility_status", "checks", "limitations",
}


def _require(condition, message):
    if not condition:
        raise ValueError("Invalid compatibility report: " + message)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _reject_nonstandard_constant(value):
    raise ValueError("Non-standard JSON constant")


def _exact_keys(value, expected):
    return type(value) is dict and set(value) == set(expected)


def parse_report(raw: bytes) -> dict:
    """Parse one bounded JSON report using a strict allowlist."""

    _require(type(raw) is bytes, "input must be bytes")
    _require(0 < len(raw) <= MAX_BYTES, "file size exceeds limit")

    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_nonstandard_constant,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Invalid compatibility report JSON") from exc

    _require(_exact_keys(data, ROOT_KEYS), "unexpected top-level fields")
    _require(
        data["report_type"] == "remeditrace.command_visibility",
        "wrong report type",
    )
    _require(
        type(data["schema_version"]) is int
        and data["schema_version"] == 1,
        "unsupported schema",
    )
    _require(
        data["scope"] == "local_command_visibility_only",
        "unexpected scope",
    )
    _require(
        data["compatibility_status"] == "not_evaluated",
        "unsupported compatibility claim",
    )
    _require(data["limitations"] == LIMITATIONS, "missing limitations")

    operating_system = data["platform"]
    _require(
        operating_system in ("Linux", "non_linux"),
        "invalid platform",
    )

    distro = data["distribution"]
    _require(
        _exact_keys(
            distro, {"id", "family_hint", "detection_status"}
        ),
        "invalid distribution metadata",
    )
    _require(
        type(distro["id"]) is str
        and re.fullmatch(r"[a-z0-9._-]{1,64}", distro["id"])
        is not None,
        "invalid distribution ID",
    )
    _require(
        distro["family_hint"] in (
            "fedora", "debian", "arch", "unknown"
        ),
        "invalid family",
    )
    _require(
        distro["detection_status"] in (
            "identified", "generic", "unavailable",
            "invalid_id", "not_applicable",
        ),
        "invalid detection status",
    )

    if operating_system == "non_linux":
        _require(
            distro == {
                "id": "unknown",
                "family_hint": "unknown",
                "detection_status": "not_applicable",
            },
            "inconsistent non-Linux metadata",
        )
    else:
        _require(
            distro["detection_status"] != "not_applicable",
            "inconsistent Linux metadata",
        )

    rows = data["checks"]
    specs = list_check_specs()

    _require(
        type(rows) is list and len(rows) == len(specs),
        "invalid number of checks",
    )

    for row, spec in zip(rows, specs):
        _require(
            _exact_keys(row, {"check_id", "status", "commands"}),
            "invalid check fields",
        )
        _require(row["check_id"] == spec.check_id, "check order differs")

        expected_commands = CHECK_COMMANDS[spec.check_id]
        commands = row["commands"]

        _require(
            type(commands) is list
            and len(commands) == len(expected_commands),
            "invalid command list",
        )

        states = []

        for entry, name in zip(commands, expected_commands):
            _require(
                _exact_keys(entry, {"name", "visibility"}),
                "invalid command fields",
            )
            _require(entry["name"] == name, "unexpected command")
            states.append(entry["visibility"])

        if operating_system == "non_linux":
            _require(
                row["status"] == "not_applicable"
                and states == ["not_checked"] * len(states),
                "inconsistent non-Linux check",
            )
        else:
            _require(
                all(state in ("visible", "not_found") for state in states),
                "invalid visibility",
            )

            if all(state == "visible" for state in states):
                expected_status = "all_visible"
            elif all(state == "not_found" for state in states):
                expected_status = "none_visible"
            else:
                expected_status = "partial_visibility"

            _require(
                row["status"] == expected_status,
                "inconsistent check status",
            )

    return data


def load_report(path) -> dict:
    """Read a bounded regular file without following its final symlink."""

    target = Path(path).expanduser()

    # Linux O_NOFOLLOW prevents a final-component symlink race.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                "Report path must not be a symlink"
            ) from exc
        raise

    try:
        # Validate the descriptor BEFORE wrapping it as a file.
        info = os.fstat(descriptor)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError(
                "Report path must be a regular file"
            )

        if info.st_size > MAX_BYTES:
            raise ValueError(
                "Report file size exceeds limit"
            )

        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_BYTES + 1)
    finally:
        # Close even when validation fails.
        os.close(descriptor)

    return parse_report(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate a RemediTrace compatibility JSON file."
    )
    parser.add_argument("file", help="Existing local JSON file")
    args = parser.parse_args(argv)

    try:
        report = load_report(args.file)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print("Report structure: VALID")
    print("Distribution:", report["distribution"]["id"])
    print("Checks:", len(report["checks"]))
    print("Compatibility:", report["compatibility_status"])
    print("Origin and observation accuracy: NOT VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
