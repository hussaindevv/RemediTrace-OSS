#!/usr/bin/env python3
"""RemediTrace portable read-only command visibility probe.

Python 3.10+ standard library only.
No external commands, network requests, or file writes.
"""

import argparse
import json
import platform
import re
import shutil

CHECKS = (
    ("linux.firewalld.service", ("systemctl",)),
    ("linux.disk.luks_presence", ("lsblk",)),
    ("linux.ssh.server_state", ("sshd", "systemctl")),
    ("linux.selinux.enforcement", ("getenforce",)),
    ("linux.firewalld.runtime_zones", ("firewall-cmd",)),
    (
        "linux.ssh.exposure_configuration",
        ("systemctl", "sshd", "ss"),
    ),
)

LIMITATIONS = (
    "PATH visibility does not prove command functionality, "
    "distribution compatibility, or system security."
)

VALID_ID = re.compile(r"[a-z0-9._-]{1,64}")


def family_hint(distro_id, id_like):
    tokens = (distro_id, *id_like.split())

    for token in tokens:
        if len(token) > 64:
            continue
        if token in ("debian", "ubuntu"):
            return "debian"
        if token == "fedora":
            return "fedora"
        if token == "arch":
            return "arch"

    return "unknown"


def detect_distribution():
    try:
        release = platform.freedesktop_os_release()
    except (OSError, ValueError):
        return {
            "id": "unknown",
            "family_hint": "unknown",
            "detection_status": "unavailable",
        }

    raw_id = release.get("ID", "")
    if not isinstance(raw_id, str):
        raw_id = ""

    if not raw_id:
        distro_id = "unknown"
        status = "generic"
    elif VALID_ID.fullmatch(raw_id) is None:
        distro_id = "unknown"
        status = "invalid_id"
    else:
        distro_id = raw_id
        status = (
            "generic" if distro_id == "linux"
            else "identified"
        )

    id_like = release.get("ID_LIKE", "")
    if not isinstance(id_like, str):
        id_like = ""

    return {
        "id": distro_id,
        "family_hint": family_hint(distro_id, id_like),
        "detection_status": status,
    }


def build_report():
    if platform.system() != "Linux":
        raise ValueError("Linux is required.")

    rows = []

    for check_id, dependencies in CHECKS:
        commands = []

        for name in dependencies:
            visibility = (
                "visible"
                if shutil.which(name) is not None
                else "not_found"
            )
            commands.append({
                "name": name,
                "visibility": visibility,
            })

        states = [
            entry["visibility"] for entry in commands
        ]

        if all(state == "visible" for state in states):
            status = "all_visible"
        elif all(state == "not_found" for state in states):
            status = "none_visible"
        else:
            status = "partial_visibility"

        rows.append({
            "check_id": check_id,
            "status": status,
            "commands": commands,
        })

    return {
        "report_type": "remeditrace.command_visibility",
        "schema_version": 1,
        "scope": "local_command_visibility_only",
        "platform": "Linux",
        "distribution": detect_distribution(),
        "compatibility_status": "not_evaluated",
        "checks": rows,
        "limitations": LIMITATIONS,
    }


def text_summary(report):
    commands = [
        command
        for row in report["checks"]
        for command in row["commands"]
    ]

    visible = sum(
        item["visibility"] == "visible"
        for item in commands
    )

    return "\n".join((
        "RemediTrace Portable Compatibility Probe",
        "--------------------------------------",
        "Distribution: " + report["distribution"]["id"],
        "Family: " + report["distribution"]["family_hint"],
        "Checks: " + str(len(report["checks"])),
        "Visible commands: " + str(visible),
        "Missing commands: " + str(len(commands) - visible),
        "Compatibility: not_evaluated",
        "",
        "Security assessment: NOT PERFORMED",
        "Report authenticity: NOT VERIFIED",
        "Automatic saving: NONE",
        "Automatic uploading: NONE",
        "",
        "This does not prove compatibility or security.",
        "Use --json to display an importable JSON report.",
    ))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline read-only Linux compatibility probe."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full JSON report.",
    )

    args = parser.parse_args(argv)

    try:
        report = build_report()
    except ValueError as exc:
        parser.error(str(exc))

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(text_summary(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
