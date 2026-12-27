"""Read-only observation of firewalld's active *runtime* zones.

This check collects configuration evidence, not a vulnerability verdict.
Configured services/ports are NOT a scan of actual external reachability.
It does not inspect permanent rules, all policies, non-firewalld providers,
or whether the configured services are listening.
"""

import re
import subprocess
from security_evidence_reporter.command_runner import run_bounded

from security_evidence_reporter.models import Finding, Status


CHECK_ID = "linux.firewalld.runtime_zones"
MAX_ZONES = 12
MAX_VALUE_LENGTH = 2000
# CLI output may annotate a zone with (default), (active), or both.
# Keep validation strict: only the name (never the annotations) becomes an
# argument to firewall-cmd.
ZONE_HEADER = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]{1,64})(?:\s+\((?P<flags>[^()]*)\))?$"
)
KNOWN_FIELDS = {
    "target", "interfaces", "sources", "services", "ports", "protocols",
    "source-ports", "masquerade", "forward", "forward-ports",
    "rich rules", "icmp-blocks", "icmp-block-inversion",
    "ingress-priority", "egress-priority",
}


def _run(*args: str) -> subprocess.CompletedProcess:
    """Query firewalld using fixed, read-only arguments (never a shell)."""
    return run_bounded(
        ["firewall-cmd", *args],
        timeout=5,
    )


def _active_zones(output: str) -> list[str]:
    """Parse zone header lines; indented interface/source lines are metadata."""
    result: list[str] = []
    for line in output.splitlines():
        if not line.strip() or line[0].isspace():
            continue
        # Fedora may print: FedoraWorkstation (default).
        # Some versions can annotate a zone with (active) or both tags.
        header = ZONE_HEADER.fullmatch(line.strip())
        if header is None:
            raise ValueError("Unrecognized active-zone output format")
        flags_text = header.group("flags")
        if flags_text is not None:
            flags = [flag.strip() for flag in flags_text.split(",")]
            if (
                not flags
                or any(flag not in {"default", "active"} for flag in flags)
                or len(set(flags)) != len(flags)
            ):
                raise ValueError("Unrecognized active-zone annotations")
        name = header.group("name")
        if name not in result:
            result.append(name)
    return result


def _zone_details(output: str) -> dict[str, str]:
    """Extract useful fields from --list-all, including multiline rich rules."""
    details: dict[str, str] = {}
    current_field = None
    field_indent = 0
    for raw in output.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        indent = len(raw.expandtabs(8)) - len(raw.expandtabs(8).lstrip())
        # A deeper line continues its field, including IPv6 addresses.
        if current_field is not None and indent > field_indent:
            old = details[current_field]
            combined = stripped if old == "(none)" else old + " | " + stripped
            details[current_field] = combined[:MAX_VALUE_LENGTH]
            continue
        if ":" in stripped:
            key, value = stripped.split(":", 1)
            if key in KNOWN_FIELDS:
                current_field = key
                field_indent = indent
                details[key] = value.strip()[:MAX_VALUE_LENGTH] or "(none)"
                continue
        current_field = None
    return details


def check_firewall_config(os_name: str) -> Finding:
    """Observe firewalld runtime configuration; never modify the firewall."""
    common = {
        "check_id": CHECK_ID,
        "title": "firewalld active runtime zones",
        "recommendation": (
            "Review active zone bindings, allowed services, explicit ports, targets, "
            "rich rules, forwarding, and policies against your network requirements. "
            "Also verify listening services and reachability independently. "
            "This check does not review permanent settings or other firewall providers."
        ),
    }
    if os_name != "Linux":
        return Finding(
            **common, status=Status.NOT_APPLICABLE,
            summary="This firewalld runtime inspection applies to Linux only.",
            evidence={"os": os_name},
        )

    evidence: dict[str, str] = {
        "scope": "firewalld runtime zones only",
        "security_verdict": "not evaluated",
    }
    try:
        state = _run("--state")
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        evidence["state_query_error"] = type(exc).__name__
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="Could not query firewalld's state; runtime configuration was not inspected.",
            evidence=evidence,
        )

    state_text = state.stdout.strip().lower()
    evidence["firewalld_state"] = state_text[:80] or "(empty)"
    if state.returncode != 0 or state_text != "running":
        evidence["state_return_code"] = str(state.returncode)
        return Finding(
            **common,
            status=Status.WARNING if state_text == "not running" else Status.UNKNOWN,
            summary=(
                "firewalld reports it is not running; runtime zones cannot be inspected. "
                "Another firewall provider may still be active."
                if state_text == "not running"
                else "Could not confirm that firewalld is running; runtime zones were not inspected."
            ),
            evidence=evidence,
        )

    try:
        active = _run("--get-active-zones")
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        evidence["zones_query_error"] = type(exc).__name__
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="firewalld is running, but the active zones could not be queried.",
            evidence=evidence,
        )

    if active.returncode != 0:
        evidence["zones_query_return_code"] = str(active.returncode)
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="firewalld is running, but the active zone query failed.",
            evidence=evidence,
        )

    try:
        zones = _active_zones(active.stdout)
    except ValueError:
        evidence["zones_output"] = active.stdout.strip()[:MAX_VALUE_LENGTH]
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="firewalld returned an unfamiliar active-zone format; inspection was not completed.",
            evidence=evidence,
        )

    evidence["active_zones"] = ", ".join(zones) if zones else "(none reported)"
    evidence["active_zone_count"] = str(len(zones))
    evidence["zone_count_query"] = "completed"

    if not zones:
        evidence["inspection"] = "completed"
        return Finding(
            **common, status=Status.UNKNOWN,
            summary=(
                "No active zone bindings were reported. This does not establish "
                "whether any traffic is permitted or blocked."
            ),
            evidence=evidence,
        )
    if len(zones) > MAX_ZONES:
        evidence["zone_limit"] = str(MAX_ZONES)
        return Finding(
            **common, status=Status.UNKNOWN,
            summary="Too many active zones for this limited inspection; no zone details were evaluated.",
            evidence=evidence,
        )

    incomplete: list[str] = []
    for idx, zone in enumerate(zones, start=1):
        prefix = f"zone_{idx:02d}_{zone}"
        try:
            result = _run(f"--zone={zone}", "--list-all")
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            evidence[f"{prefix}.error"] = type(exc).__name__
            incomplete.append(zone)
            continue
        if result.returncode != 0:
            evidence[f"{prefix}.error"] = f"return code {result.returncode}"
            incomplete.append(zone)
            continue
        details = _zone_details(result.stdout)
        if not details:
            evidence[f"{prefix}.error"] = "empty or unrecognized zone details"
            incomplete.append(zone)
            continue
        for key, value in details.items():
            evidence[f"{prefix}.{key.replace(' ', '_')}"] = value

    evidence["inspection"] = "incomplete" if incomplete else "completed"
    if incomplete:
        evidence["unreadable_zones"] = ", ".join(incomplete)
        return Finding(
            **common, status=Status.UNKNOWN,
            summary=(
                f"Read some runtime zone details, but could not inspect "
                f"{len(incomplete)} of {len(zones)} active zone(s)."
            ),
            evidence=evidence,
        )

    # Deliberately UNKNOWN: configuration *was* collected, but we have not
    # assessed the system-specific policy, network exposure, or reachability.
    return Finding(
        **common, status=Status.UNKNOWN,
        summary=(
            f"Collected firewalld runtime configuration for {len(zones)} active zone(s). "
            "Whether these rules are safe or externally reachable is unverified."
        ),
        evidence=evidence,
    )
