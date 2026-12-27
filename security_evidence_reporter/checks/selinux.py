"""Read-only SELinux *current mode* check on Linux.

This detects only the reported SELinux mode. It does not inspect policy,
individual permissive domains, denials, or persistent boot configuration.
"""

import subprocess
from security_evidence_reporter.command_runner import run_bounded
from pathlib import Path

from security_evidence_reporter.models import Finding, Status


CHECK_ID = "linux.selinux.enforcement"
SELINUX_ENFORCE_PATH = Path("/sys/fs/selinux/enforce")


def _mode_finding(mode: str, evidence: dict[str, str]) -> Finding:
    """Turn a verified SELinux mode into a narrowly scoped finding."""
    common = {
        "check_id": CHECK_ID,
        "title": "SELinux enforcement mode",
        "evidence": evidence,
        "recommendation": (
            "Review SELinux mode, loaded policy, and any permissive domains "
            "before changing configuration. Enforcing mode alone does not "
            "prove that all processes are restricted by a suitable policy."
        ),
    }

    if mode == "enforcing":
        return Finding(
            **common,
            status=Status.PASS,
            summary=(
                "SELinux reports enforcing mode. Policy quality and "
                "per-domain exceptions have not been verified."
            ),
        )
    if mode == "permissive":
        return Finding(
            **common,
            status=Status.WARNING,
            summary=(
                "SELinux is permissive: violations can be logged but "
                "are not blocked by SELinux policy enforcement."
            ),
        )
    if mode == "disabled":
        return Finding(
            **common,
            status=Status.WARNING,
            summary="SELinux reports disabled mode; its policy is not enforcing.",
        )
    return Finding(
        **common,
        status=Status.UNKNOWN,
        summary="SELinux current mode could not be reliably determined.",
    )


def check_selinux(os_name: str) -> Finding:
    """Read SELinux state without modifying system settings or requiring root."""
    if os_name != "Linux":
        return Finding(
            check_id=CHECK_ID,
            title="SELinux enforcement mode",
            status=Status.NOT_APPLICABLE,
            summary="This SELinux check applies to Linux only.",
            evidence={"os": os_name},
            recommendation="Run this check on a Linux system using SELinux.",
        )

    evidence: dict[str, str] = {"command": "getenforce"}
    try:
        result = run_bounded(
            ["getenforce"],
            timeout=5,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        evidence["command_error"] = type(exc).__name__
    else:
        if result.returncode == 0:
            mode = result.stdout.strip().lower()
            if mode in {"enforcing", "permissive", "disabled"}:
                evidence["source"] = "getenforce"
                evidence["mode"] = mode
                return _mode_finding(mode, evidence)
            evidence["command_output"] = (mode or "(empty)")[:80]
        else:
            evidence["command_returncode"] = str(result.returncode)

    # The sysfs file reports runtime enforcement only when SELinux is active.
    # It cannot by itself prove that SELinux is disabled if the file is absent.
    evidence["fallback_path"] = str(SELINUX_ENFORCE_PATH)
    try:
        raw = SELINUX_ENFORCE_PATH.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        evidence["fallback_error"] = type(exc).__name__
        return _mode_finding("unknown", evidence)

    evidence["source"] = "selinuxfs"
    evidence["enforce_value"] = raw[:80]
    if raw == "1":
        evidence["mode"] = "enforcing"
        return _mode_finding("enforcing", evidence)
    if raw == "0":
        evidence["mode"] = "permissive"
        return _mode_finding("permissive", evidence)
    return _mode_finding("unknown", evidence)
