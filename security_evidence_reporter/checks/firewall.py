"""A narrow check of the firewalld service on systemd-based Linux."""

import subprocess
from security_evidence_reporter.command_runner import run_bounded

from security_evidence_reporter.models import Finding, Status


CHECK_ID = "linux.firewalld.service"


def check_firewalld(os_name: str) -> Finding:
    """Check service state only; do NOT infer overall firewall protection."""
    common = {
        "check_id": CHECK_ID,
        "title": "firewalld service state",
        "recommendation": (
            "Review the machine's actual firewall provider and rules. "
            "An active service alone does not prove traffic is filtered correctly."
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
            ["systemctl", "is-active", "firewalld.service"],
            timeout=5,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return Finding(
            **common,
            status=Status.UNKNOWN,
            summary="Could not query firewalld; no firewall conclusion can be drawn.",
            evidence={"error": type(exc).__name__},
        )

    state = result.stdout.strip().lower()
    evidence = {
        "command": "systemctl is-active firewalld.service",
        "state": state or "(no output)",
        "state_return_code": str(result.returncode),
    }

    # systemctl is-active may return "inactive" for a missing unit.
    # A separate read-only LoadState query distinguishes that case.
    if state in {"inactive", "failed"} and result.returncode == 3:
        try:
            load_result = run_bounded(
                [
                    "systemctl", "show", "firewalld.service",
                    "--property=LoadState", "--value",
                ],
                timeout=5,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            load_state = "unavailable"
        else:
            reported = load_result.stdout.strip().lower()
            if (
                load_result.returncode == 0
                and reported in {"loaded", "masked", "not-found"}
            ):
                load_state = reported
            else:
                load_state = "unavailable"

        evidence["load_state"] = load_state

        if load_state not in {"loaded", "masked"}:
            return Finding(
                **common,
                status=Status.UNKNOWN,
                summary=(
                    "firewalld unit was not found or its LoadState was unverified. "
                    "No conclusion about overall firewall "
                    "protection can be drawn."
                ),
                evidence=evidence,
            )

    if result.returncode == 0 and state == "active":
        return Finding(
            **common,
            status=Status.PASS,
            summary="The firewalld service is active (its rules are not yet verified).",
            evidence=evidence,
        )

    if state in {"inactive", "failed"} and result.returncode == 3:
        return Finding(
            **common,
            status=Status.WARNING,
            summary="firewalld is not active; another firewall may still be in use.",
            evidence=evidence,
        )

    return Finding(
        **common,
        status=Status.UNKNOWN,
        summary="firewalld service state could not be reliably determined.",
        evidence=evidence,
    )
