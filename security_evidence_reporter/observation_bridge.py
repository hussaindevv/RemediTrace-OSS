"""Read-only bridge between legacy findings and typed observations.

Preserves assessment schema v1. No file writes or policy claims.
Saved files must be integrity-checked before being passed here.
"""

import re

from security_evidence_reporter.comparison import compare_assessments
from security_evidence_reporter.scanner_fact_bridge import _extract
from security_evidence_reporter.observations import (
    Observation,
    compare_observations,
)
from security_evidence_reporter.validation import validate_assessment


SSH_CONFIG_KEYS = (
    "permitrootlogin",
    "passwordauthentication",
    "permitemptypasswords",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "allowtcpforwarding",
    "x11forwarding",
    "authenticationmethods",
    "port",
)

SERVICE_STATES = {
    "active", "inactive", "failed",
    "activating", "deactivating", "reloading",
}


def extract_observations(assessment: dict) -> list[Observation]:
    """Project known evidence fields into typed facts.

    This validates the assessment structure, but cannot itself
    establish the authenticity of an assessment dictionary.
    """

    validate_assessment(assessment)
    observations = []

    def add(check_id, key, value, source, scope):
        observations.append(
            Observation(
                check_id=check_id,
                key=key,
                value=value,
                source=source,
                scope=scope,
            )
        )

    for finding in assessment["findings"]:
        check_id = finding["check_id"]
        evidence = finding["evidence"]

        if check_id == "linux.ssh.exposure_configuration":
            if evidence.get("sshd_T_status") == "completed":
                for key in SSH_CONFIG_KEYS:
                    value = evidence.get(f"config.{key}")

                    if (
                        type(value) is str
                        and 0 < len(value.strip()) <= 180
                    ):
                        add(
                            check_id,
                            f"config.{key}",
                            value.strip(),
                            "Recorded sshd -T output",
                            "Baseline SSH configuration; "
                            "conditional Match rules not evaluated",
                        )

            for unit in ("sshd.service", "ssh.service", "sshd.socket", "ssh.socket"):
                state = evidence.get(f"unit.{unit}")
                if state in SERVICE_STATES if type(state) is str else False:
                    add(
                        check_id,
                        f"unit.{unit}",
                        state,
                        "Recorded systemctl result",
                        "Local systemd unit state only",
                    )

        elif check_id == "linux.selinux.enforcement":
            mode = evidence.get("mode")
            source = evidence.get("source")

            if (
                mode in ("enforcing", "permissive", "disabled")
                and source in ("getenforce", "selinuxfs")
            ):
                add(
                    check_id,
                    "mode",
                    mode,
                    f"Recorded {source} result",
                    "Reported current SELinux mode only",
                )

        elif check_id == "linux.firewalld.service":
            state = evidence.get("state")

            if _extract(check_id, evidence) is not None:
                add(
                    check_id,
                    "state",
                    state,
                    "Recorded systemctl result",
                    "firewalld service only; rules not assessed",
                )

        elif check_id == "linux.ssh.server_state":
            state = evidence.get("service_state")

            if type(state) is str and state in SERVICE_STATES:
                add(
                    check_id,
                    "service_state",
                    state,
                    "Recorded systemctl result",
                    "OpenSSH service only; socket activation "
                    "and external access not established",
                )

        elif check_id == "linux.disk.luks_presence":
            count = evidence.get("luks_device_count")

            if (
                type(count) is str
                and count.isascii()
                and count.isdigit()
                and len(count) <= 6
            ):
                add(
                    check_id,
                    "luks_device_count",
                    int(count),
                    "Recorded lsblk result",
                    "Detected LUKS devices; encryption "
                    "coverage not established",
                )

        elif check_id == "linux.firewalld.runtime_zones":
            count = evidence.get("active_zone_count")

            if (
                type(count) is str
                and count.isascii()
                and count.isdigit()
                and len(count) <= 3
            ):
                add(
                    check_id,
                    "active_zone_count",
                    int(count),
                    "Recorded firewall-cmd result",
                    "Active runtime-zone count; firewall "
                    "policy and reachability not assessed",
                )

            if evidence.get("inspection") == "completed":
                zone_fields = {}
                for field, value in sorted(evidence.items()):
                    if (re.fullmatch(r"zone_[0-9]+_([A-Za-z0-9_.-]{1,64})\.(services|ports|rich_rules|target|forward_ports)", field)
                            and isinstance(value, str) and 0 < len(value) <= 2000):
                        name = "zone." + field.split("_", 2)[2]
                        if name in zone_fields:
                            zone_fields[name] = None
                        else:
                            zone_fields[name] = value
                for name, value in zone_fields.items():
                    if value is not None:
                        add(check_id, name, value, "Recorded firewall-cmd zone details",
                            "Runtime configuration; reachability not established")

    return sorted(
        observations,
        key=lambda item: (item.check_id, item.key),
    )


def compare_assessment_observations(before: dict, after: dict) -> dict:
    """Compare typed facts after existing host/time validation.

    Neither input is modified. A changed fact is not by itself
    proof of remediation or overall security improvement.
    """

    base = compare_assessments(before, after)

    changes = compare_observations(
        extract_observations(before),
        extract_observations(after),
    )

    return {
        "before_assessment_id": base["before_assessment_id"],
        "after_assessment_id": base["after_assessment_id"],
        "observation_changes": changes,
    }
