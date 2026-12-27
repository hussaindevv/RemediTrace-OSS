
"""Read-only LUKS encryption detection for Linux."""

import json
import subprocess
from security_evidence_reporter.command_runner import run_bounded

from security_evidence_reporter.models import Finding, Status


CHECK_ID = "linux.disk.luks_presence"


def check_encryption(os_name: str) -> Finding:
    common = {
        "check_id": CHECK_ID,
        "title": "LUKS encryption presence",
        "recommendation": (
            "Review encryption coverage for the operating system, "
            "sensitive partitions, and additional storage devices."
        ),
    }

    if os_name != "Linux":
        return Finding(
            **common,
            status=Status.NOT_APPLICABLE,
            summary="This check runs on Linux only.",
            evidence={"os": os_name},
        )

    try:
        result = run_bounded(
            ["lsblk", "--json", "--list", "--output", "MAJ:MIN,FSTYPE"],
            timeout=5,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return Finding(
            **common,
            status=Status.UNKNOWN,
            summary="Could not inspect storage devices.",
            evidence={"error": type(exc).__name__},
        )

    if result.returncode != 0:
        return Finding(
            **common,
            status=Status.UNKNOWN,
            summary="Storage inspection command failed.",
            evidence={"returncode": str(result.returncode)},
        )

    try:
        devices = json.loads(result.stdout)["blockdevices"]
        if not isinstance(devices, list) or not devices:
            raise ValueError("No usable device inventory")
        seen = {}
        for device in devices:
            if not isinstance(device, dict):
                raise ValueError("Malformed device")
            identity = device.get("maj:min")
            filesystem = device.get("fstype")
            if (not isinstance(identity, str) or not identity
                    or "fstype" not in device
                    or (filesystem is not None and not isinstance(filesystem, str))):
                raise ValueError("Incomplete device information")
            if identity in seen and seen[identity] != filesystem:
                raise ValueError("Conflicting device information")
            seen[identity] = filesystem
        if not any(value and value.strip() for value in seen.values()):
            raise ValueError("No readable filesystem types")
    except (KeyError, ValueError, TypeError, RecursionError):
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="Storage inventory is empty or incomplete; LUKS presence cannot be determined.",
            evidence={"inventory": "unavailable"},
        )
    luks_count = sum(value == "crypto_LUKS" for value in seen.values())

    if luks_count > 0:
        return Finding(
            **common,
            status=Status.PASS,
            summary=(
                "LUKS detected on at least one device. "
                "Complete encryption coverage is not verified."
            ),
            evidence={"luks_device_count": str(luks_count), "inventory": "structured"},
        )

    return Finding(
        **common,
        status=Status.WARNING,
        summary=(
            "No LUKS device detected. "
            "Other encryption methods may still be in use."
        ),
        evidence={"luks_device_count": "0", "inventory": "structured"},
    )
