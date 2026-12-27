"""Read-only SSH activation, TCP listener and effective configuration evidence.

The inspection is intentionally conservative:
* systemd unit state does not establish remote reachability;
* an open TCP port cannot be attributed to sshd without process inspection;
* `sshd -T` describes a baseline configuration, not every Match context;
* failure to run `sshd -T` is NOT proof that settings are safe or unsafe.

No scan connects to a network endpoint or modifies sshd, firewall, or systemd.
"""

import shutil
import subprocess
from security_evidence_reporter.command_runner import run_bounded

from security_evidence_reporter.models import Finding, Status
from security_evidence_reporter.checks.ssh_unit_state import observe_unit, confirmed_inactive


CHECK_ID = "linux.ssh.exposure_configuration"
TIMEOUT_SECONDS = 5
MAX_VALUE = 180
MAX_MATCHES = 12
MAX_PORTS = 12

# We only record selected non-secret fields. Effective config may vary under
# Match rules for different users, addresses, and connection contexts.
CONFIG_KEYS = (
    "permitrootlogin",
    "passwordauthentication",
    "permitemptypasswords",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "authenticationmethods",
    "allowtcpforwarding",
    "x11forwarding",
    "port",
)



def _run(command: list[str]) -> subprocess.CompletedProcess:
    """Only execute fixed, read-only commands, without a shell."""
    return run_bounded(
        command,
        timeout=TIMEOUT_SECONDS,
    )



def _unit_state(unit: str, evidence: dict[str, str]) -> str:
    """Use the same systemd interpretation as the SSH state check."""
    return observe_unit(unit, _run, evidence)


def _effective_settings(output: str) -> dict[str, str]:
    """Parse sshd -T output, accepting only known config keys."""
    parsed: dict[str, str] = {}
    seen_ports: list[str] = []
    for line in output.splitlines():
        pieces = line.strip().split(None, 1)
        if len(pieces) != 2:
            continue
        key, value = pieces[0].lower(), pieces[1].strip()
        if key not in CONFIG_KEYS or not value:
            continue
        if key == "port":
            if value.isascii() and value.isdigit() and 1 <= int(value) <= 65535:
                if value not in seen_ports and len(seen_ports) < MAX_PORTS:
                    seen_ports.append(value)
        else:
            parsed[key] = value[:MAX_VALUE]
    if seen_ports:
        parsed["port"] = ", ".join(seen_ports)
    return parsed



def _tcp_listeners(output: str) -> list[tuple[int, str]]:
    """Parse local listening TCP endpoints from `ss -H -ltn`.

    Never return a process attribution: `ss` without privileged process
    metadata cannot establish whether a listener belongs to sshd.
    """
    found: list[tuple[int, str]] = []
    for line in output.splitlines():
        cells = line.split()
        if len(cells) < 5 or cells[0].upper() != "LISTEN":
            continue
        endpoint = cells[3]
        if ":" not in endpoint:
            continue
        text_port = endpoint.rsplit(":", 1)[-1]
        if not text_port.isascii() or not text_port.isdigit():
            continue
        port = int(text_port)
        if not (1 <= port <= 65535):
            continue
        found.append((port, endpoint[:MAX_VALUE]))
    return found



def check_ssh_inspection(os_name: str) -> Finding:
    """Collect local SSH evidence without privilege or configuration changes."""
    common = {
        "check_id": CHECK_ID,
        "title": "OpenSSH exposure and authentication inspection",
        "recommendation": (
            "Review SSH service and socket activation, listening process ownership, "
            "port bindings, effective authentication settings, and conditional "
            "Match rules. Verify external reachability separately. "
            "This check does not modify settings or attempt a network connection."
        ),
    }
    if os_name != "Linux":
        return Finding(
            **common, status=Status.NOT_APPLICABLE,
            summary="This SSH inspection currently applies to Linux only.",
            evidence={"os": os_name},
        )

    evidence: dict[str, str] = {
        "scope": "local systemd units, TCP listeners, baseline sshd -T settings",
        "network_connection_attempted": "no",
        "listener_process_attribution": "not verified",
        "external_reachability": "not tested",
        "conditional_match_rules": "not evaluated",
        "security_verdict": "not established",
    }

    # On Fedora the conventional units are sshd.service and sshd.socket.
    # ssh.socket is also checked for Debian/Ubuntu-style unit naming.
    if shutil.which("systemctl") is None:
        states = {}
        for unit in ("sshd.service", "ssh.service", "sshd.socket", "ssh.socket"):
            evidence[f"unit.{unit}"] = "systemctl_unavailable"
            states[unit] = "unknown"
    else:
        states = {
            unit: _unit_state(unit, evidence)
            for unit in ("sshd.service", "ssh.service", "sshd.socket", "ssh.socket")
        }

    activation_observed = any(state == "active" for state in states.values())
    evidence["activation_reported"] = "yes" if activation_observed else "not confirmed"

    sshd_path = shutil.which("sshd")
    configured_ports: set[int] = set()
    settings: dict[str, str] = {}
    if sshd_path is None:
        evidence["sshd_T_status"] = "sshd_not_found_in_PATH"
    else:
        try:
            result = _run([sshd_path, "-T"])
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            evidence["sshd_T_status"] = f"query_error:{type(exc).__name__}"
        else:
            if result.returncode != 0:
                evidence["sshd_T_status"] = f"nonzero_exit:{result.returncode}"
                if result.stderr.strip():
                    evidence["sshd_T_error_excerpt"] = result.stderr.strip().splitlines()[0][:MAX_VALUE]
            else:
                settings = _effective_settings(result.stdout)
                evidence["sshd_T_status"] = "completed" if settings else "empty_or_unrecognized_output"
                for key, value in settings.items():
                    evidence[f"config.{key}"] = value
                if "port" in settings:
                    configured_ports = {int(p.strip()) for p in settings["port"].split(",")}

    # Include TCP/22 as a conventional candidate even when sshd -T is missing.
    # None of these addresses is asserted to belong to an SSH process.
    candidate_ports = {22} | configured_ports
    evidence["candidate_port_basis"] = (
        "TCP/22 and any baseline sshd -T ports; process ownership not verified"
    )
    evidence["candidate_ports"] = ", ".join(str(p) for p in sorted(candidate_ports))

    if shutil.which("ss") is None:
        evidence["tcp_listener_query"] = "ss_unavailable"
    else:
        try:
            result = _run(["ss", "-H", "-ltn"])
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            evidence["tcp_listener_query"] = f"query_error:{type(exc).__name__}"
        else:
            if result.returncode != 0:
                evidence["tcp_listener_query"] = f"nonzero_exit:{result.returncode}"
            else:
                evidence["tcp_listener_query"] = "completed"
                matched = [address for port, address in _tcp_listeners(result.stdout)
                           if port in candidate_ports]
                evidence["candidate_tcp_listeners"] = (
                    " | ".join(matched[:MAX_MATCHES]) if matched else "(none matched)"
                )
                if len(matched) > MAX_MATCHES:
                    evidence["candidate_tcp_listeners_truncated"] = "yes"

    risky = []
    if settings.get("permitrootlogin", "").lower() == "yes":
        risky.append("PermitRootLogin yes")
    if settings.get("permitemptypasswords", "").lower() == "yes":
        risky.append("PermitEmptyPasswords yes")

    if activation_observed and risky:
        evidence["configuration_review_flags"] = ", ".join(risky)
        return Finding(
            **common,
            status=Status.WARNING,
            summary=(
                "SSH service or socket activation is reported, and the baseline "
                "configuration contains settings requiring security review: "
                + ", ".join(risky) + ". Per-connection Match rules are unverified."
            ),
            evidence=evidence,
        )

    if risky:
        evidence["configuration_review_flags"] = ", ".join(risky)

    if activation_observed:
        summary = (
            "An SSH service or socket unit is active. Collected local activation, "
            "candidate TCP listeners, and available baseline SSH settings; "
            "actual reachability and connection-specific policy remain unverified."
        )
    elif confirmed_inactive(states.values()):
        summary = (
            "No active SSH service or socket was reported by the checked systemd "
            "units. Other activation methods, listener ownership, and exposure "
            "have not been ruled out."
        )
    else:
        summary = (
            "SSH activation or configuration could not be fully established. "
            "Local evidence was collected where available; exposure remains unverified."
        )
    return Finding(**common, status=Status.UNKNOWN, summary=summary, evidence=evidence)
