
"""Read-only OpenSSH server availability assessment."""

import shutil
import subprocess
from security_evidence_reporter.command_runner import run_bounded
from pathlib import Path

from security_evidence_reporter.models import Finding, Status
from security_evidence_reporter.checks.ssh_unit_state import observe_unit, confirmed_inactive


CHECK_ID = "linux.ssh.server_state"


UNIT_NAMES = (
    "sshd.service",
    "ssh.service",
    "sshd.socket",
    "ssh.socket",
)


def _known_sshd_binary_present() -> bool:
    """Look for a server file in conventional Linux locations.

    This does not execute the binary or prove server activation.
    """
    locations = (
        "/usr/sbin/sshd",
        "/sbin/sshd",
        "/usr/local/sbin/sshd",
    )

    for location in locations:
        try:
            if Path(location).is_file():
                return True
        except OSError:
            continue

    return False


def _query_unit_state(unit: str, evidence=None) -> str:
    """Query one common systemd unit without modifying it."""
    if evidence is None:
        evidence = {}
    def run(command):
        return run_bounded(command, timeout=5,)
    return observe_unit(unit, run, evidence)


def check_ssh(os_name: str) -> Finding:
    """Observe common Linux SSH service and socket activation."""
    common = {
        "check_id": CHECK_ID,
        "title": "OpenSSH server state",
        "recommendation": (
            "Review active SSH services and socket units, "
            "authentication settings, host keys, and access "
            "restrictions. Unit state alone does not establish "
            "remote reachability or complete security."
        ),
    }

    if os_name != "Linux":
        return Finding(
            **common,
            status=Status.NOT_APPLICABLE,
            summary="This check applies to Linux only.",
            evidence={"os": os_name},
        )

    # PATH absence is not evidence that SSH is uninstalled.
    if shutil.which("sshd") is not None:
        binary_visibility = "path_visible"
    elif _known_sshd_binary_present():
        binary_visibility = "common_file_present"
    else:
        binary_visibility = "not_confirmed"

    # Query activation independently from executable discovery.
    unit_evidence = {}
    states = {
        unit: _query_unit_state(unit, unit_evidence)
        for unit in UNIT_NAMES
    }

    active_units = [
        unit
        for unit, state in states.items()
        if state == "active"
    ]

    service_units = ("sshd.service", "ssh.service")
    service_states = [
        states[unit] for unit in service_units
    ]

    if "active" in service_states:
        service_state = "active"
    elif confirmed_inactive(service_states):
        service_state = "inactive"
    else:
        service_state = "unknown"

    evidence = {
        "service_state": service_state,
        "observed_active_units": (
            ", ".join(active_units)
            if active_units
            else "(none confirmed)"
        ),
        "scope": "four common systemd SSH service/socket units",
        "external_reachability": "not tested",
        "sshd_binary_visibility": binary_visibility,
    }

    evidence.update(unit_evidence)

    if active_units:
        return Finding(
            **common,
            status=Status.WARNING,
            summary=(
                "At least one SSH service or socket unit "
                "reports active. Review authentication "
                "configuration and exposure separately."
            ),
            evidence=evidence,
        )

    if binary_visibility != "not_confirmed" and confirmed_inactive(states.values()):
        return Finding(
            **common,
            status=Status.PASS,
            summary=(
                "The checked SSH service and socket units are "
                "inactive or explicitly not found. At least one "
                "unit reports inactive. Other activation "
                "methods have not been ruled out."
            ),
            evidence=evidence,
        )

    return Finding(
        **common,
        status=Status.UNKNOWN,
        summary=(
            "No checked SSH unit was confirmed active. "
            "One or more unit states or SSH installation "
            "observations are inconclusive. "
            "SSH activation and exposure remain unverified."
        ),
        evidence=evidence,
    )
