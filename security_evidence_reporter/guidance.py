"""Human-readable, read-only follow-up guidance for assessment findings.

No commands are executed. Guidance is advisory and cannot alter scan results,
fix a finding, verify external exposure, or certify a system as secure.
"""

from __future__ import annotations

from typing import Any


# Templates intentionally contain only review suggestions and read-only commands.
# A PASS means the narrow original condition was observed, not 'fully secure'.
_LIBRARY: dict[str, dict[str, Any]] = {
    "linux.firewalld.service": {
        "why": (
            "The firewalld service state is one signal about local firewall management. "
            "An active daemon does not establish that the effective rules are appropriate; "
            "an inactive daemon does not prove there is no other firewall."
        ),
        "review": (
            "Identify the firewall provider in use. Check the running service, active "
            "zones, interface bindings, and intended inbound access before considering "
            "any firewall changes. Avoid interrupting remote access."
        ),
        "commands": (
            "systemctl is-active firewalld.service",
            "firewall-cmd --state",
            "firewall-cmd --get-active-zones",
        ),
        "evidence": (
            "Before/after service state and active zone list",
            "Approval or explanation of the intended firewall policy",
            "A new assessment after any administrator-reviewed change",
        ),
        "limits": (
            "No firewall rule evaluation, packet filtering test, or external reachability "
            "test is performed by this service-state check."
        ),
    },
    "linux.disk.luks_presence": {
        "why": (
            "LUKS presence shows that at least one detected device uses LUKS, "
            "not that every sensitive volume is encrypted. No detected LUKS device "
            "does not rule out other encryption methods."
        ),
        "review": (
            "Inventory the operating-system, home, swap, removable, and backup "
            "storage locations. Map each sensitive mount point to its underlying "
            "storage device before deciding whether encryption coverage is adequate."
        ),
        "commands": (
            "lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINTS",
            "findmnt -no SOURCE /",
        ),
        "evidence": (
            "Storage inventory showing encryption containers and mount points",
            "Scope of sensitive storage, including backups",
            "New LUKS-presence scan and an independent coverage review",
        ),
        "limits": (
            "This detector counts LUKS signatures only; it does not validate "
            "passphrases, key management, coverage, or backup encryption."
        ),
    },
    "linux.ssh.server_state": {
        "why": (
            "A systemd service being active or inactive alone does not prove "
            "whether an SSH endpoint is reachable. Socket activation and other "
            "launch methods may affect the result."
        ),
        "review": (
            "Confirm whether remote administration is required and who should "
            "connect. Examine service and socket activation, local listeners, "
            "authentication policy, and access restrictions before making changes."
        ),
        "commands": (
            "systemctl is-active sshd.service",
            "systemctl is-active sshd.socket",
            "ss -H -ltn",
        ),
        "evidence": (
            "Service/socket states and local listening TCP endpoints",
            "Approved remote access requirements",
            "A new scan after an authorized configuration change",
        ),
        "limits": (
            "An inactive sshd.service is not a complete exposure assessment; "
            "listener ownership and network reachability are outside this check."
        ),
    },
    "linux.selinux.enforcement": {
        "why": (
            "SELinux enforcing mode applies a loaded security policy. Permissive "
            "mode logs but does not block policy violations, and disabled mode "
            "does not enforce SELinux policy."
        ),
        "review": (
            "Review the current and boot-time SELinux modes, policy suitability, "
            "and any permissive domains. Investigate application denials with the "
            "system administrator before changing enforcement. Do not disable "
            "SELinux as a shortcut to resolve application problems."
        ),
        "commands": (
            "getenforce",
            "sestatus",
        ),
        "evidence": (
            "Current mode output and applicable SELinux policy context",
            "Approved explanation for exceptions or permissive domains",
            "A new scan after any controlled change",
        ),
        "limits": (
            "Enforcing mode does not prove that policies are comprehensive; "
            "domain-specific permissive exceptions and policy quality are not checked."
        ),
    },
    "linux.firewalld.runtime_zones": {
        "why": (
            "Runtime zones describe currently configured firewall permissions. "
            "An allowed service or port is not proof that a process is listening "
            "or that the service is reachable externally."
        ),
        "review": (
            "Compare zone bindings, services, port ranges, forwarding, and rich "
            "rules with approved access requirements. Examine runtime versus "
            "permanent rules and separately identify local listening services. "
            "Do not automatically remove Fedora Workstation defaults."
        ),
        "commands": (
            "firewall-cmd --get-active-zones",
            "firewall-cmd --list-all-zones",
            "firewall-cmd --permanent --list-all-zones",
            "ss -H -ltn",
        ),
        "evidence": (
            "Active zone bindings and runtime configuration",
            "Relevant permanent configuration and authorized access inventory",
            "Local listener evidence and separate reachability review if approved",
        ),
        "limits": (
            "This check does not establish network reachability, verify firewall "
            "policy safety, or inspect all possible firewall providers."
        ),
    },
    "linux.ssh.exposure_configuration": {
        "why": (
            "SSH service, socket, listener, and effective configuration evidence "
            "can help investigate remote-access risks. Baseline sshd settings "
            "may differ for specific users or connection contexts."
        ),
        "review": (
            "Confirm authorized SSH use and inspect service/socket activation, "
            "local TCP listeners, root login, password authentication, empty-password "
            "settings, and authorized user restrictions. Treat missing host keys or "
            "permissions as evidence gaps, not secure defaults."
        ),
        "commands": (
            "systemctl is-active sshd.service",
            "systemctl is-active sshd.socket",
            "ss -H -ltn",
            "sshd -T",
        ),
        "evidence": (
            "Local service/socket states and listener inventory",
            "Effective baseline sshd settings where the command is available",
            "Context-specific configuration review and a fresh scan",
        ),
        "limits": (
            "Local TCP listeners are not attributed to sshd by this check, and "
            "sshd -T may fail without host keys. Match-context policy and external "
            "network reachability are not fully verified."
        ),
    },
}

_GENERIC = {
    "why": "This check describes a narrowly observed condition, not a complete security verdict.",
    "review": "Review the finding and applicable system policy with an authorized administrator.",
    "commands": (),
    "evidence": ("Retain the original assessment and a fresh assessment after review",),
    "limits": "No check-specific remediation instructions are available for this control.",
}

_STATUS_FOCUS = {
    "pass": (
        "MAINTAIN & VALIDATE",
        "The specific test passed. Keep the present evidence, review coverage and "
        "exceptions, and avoid claiming the whole system is secure.",
    ),
    "warning": (
        "REVIEW RECOMMENDED",
        "The check identified a condition worth reviewing. Confirm the real "
        "requirement and potential impact before making any manual change.",
    ),
    "fail": (
        "REVIEW RECOMMENDED",
        "The tested condition failed. Determine cause and business context "
        "before an administrator makes a change.",
    ),
    "unknown": (
        "COLLECT MORE EVIDENCE",
        "This check did not establish a security verdict. Determine what evidence "
        "was missing; do not interpret UNKNOWN as PASS or as an automatic failure.",
    ),
    "not_applicable": (
        "NOT APPLICABLE",
        "This check does not apply in the reported context. Use a platform-"
        "appropriate verification instead of treating this as PASS.",
    ),
}


def build_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Return advisory guidance for one saved finding; no I/O or shell calls."""
    if not isinstance(finding, dict):
        raise ValueError("Finding must be an object")
    check_id = finding.get("check_id")
    status = finding.get("status")
    if not isinstance(check_id, str) or not check_id.strip():
        raise ValueError("Finding must have a check_id")
    if status not in _STATUS_FOCUS:
        raise ValueError("Finding status is unsupported")
    title = finding.get("title")
    summary = finding.get("summary")
    template = _LIBRARY.get(check_id, _GENERIC)
    focus, next_action = _STATUS_FOCUS[status]
    return {
        "check_id": check_id,
        "title": title if isinstance(title, str) and title.strip() else check_id,
        "status": status,
        "observed_summary": summary if isinstance(summary, str) else "Not provided",
        "focus": focus,
        "next_action": next_action,
        "why_it_matters": template["why"],
        "what_to_review": template["review"],
        "verification_commands": list(template["commands"]),
        "evidence_to_retain": list(template["evidence"]),
        "limitations": template["limits"],
        "safety_note": (
            "Guidance only. Commands shown are intended to inspect local state; "
            "they are never executed by this screen. Changes require human "
            "authorization. A new assessment can document an observed change "
            "but cannot by itself prove remediation or external reachability."
        ),
    }


def format_guidance(guidance: dict[str, Any]) -> str:
    """Create plain text suitable for copying or saving outside the app."""
    commands = guidance["verification_commands"]
    evidence = guidance["evidence_to_retain"]
    command_text = "\n".join(f"  {cmd}" for cmd in commands) if commands else "  No commands supplied for this check."
    evidence_text = "\n".join(f"  - {item}" for item in evidence)
    return (
        f"REMEDITRACE — REMEDIATION GUIDANCE\n"
        f"Check: {guidance['title']} [{guidance['check_id']}]\n"
        f"Observed status: {guidance['status'].upper()}\n"
        f"Observation: {guidance['observed_summary']}\n"
        f"Focus: {guidance['focus']}\n\n"
        f"Next action:\n{guidance['next_action']}\n\n"
        f"Why it matters:\n{guidance['why_it_matters']}\n\n"
        f"What to review:\n{guidance['what_to_review']}\n\n"
        f"Read-only verification commands (copy; never run automatically):\n{command_text}\n\n"
        f"Evidence to retain:\n{evidence_text}\n\n"
        f"Limits:\n{guidance['limitations']}\n\n"
        f"Safety note:\n{guidance['safety_note']}\n"
    )
