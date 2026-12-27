"""Read-only command-visibility diagnostics for Linux scanners.

This module does not run scanners or shell commands.
PATH visibility is not proof of scanner compatibility or security.
"""

from dataclasses import dataclass
from types import MappingProxyType
import platform
import shutil

from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.linux_distribution import (
    identify_distribution,
)


# Commands actually referenced by the six existing scanners.
# These are visibility probes, not security requirements.
CHECK_COMMANDS = MappingProxyType({
    "linux.firewalld.service": ("systemctl",),
    "linux.disk.luks_presence": ("lsblk",),
    "linux.ssh.server_state": ("sshd", "systemctl"),
    "linux.selinux.enforcement": ("getenforce",),
    "linux.firewalld.runtime_zones": ("firewall-cmd",),
    "linux.ssh.exposure_configuration": (
        "systemctl", "sshd", "ss",
    ),
})


@dataclass(frozen=True)
class CheckDependencyDiagnostic:
    check_id: str
    commands: tuple[str, ...]
    visible_commands: tuple[str, ...]
    missing_commands: tuple[str, ...]
    status: str


@dataclass(frozen=True)
class CompatibilityDiagnostics:
    os_name: str
    distro_id: str
    family_hint: str
    detection_status: str
    check_diagnostics: tuple[CheckDependencyDiagnostic, ...]
    compatibility_status: str = "not_evaluated"


def diagnose_dependencies(os_name=None) -> CompatibilityDiagnostics:
    """Inspect PATH visibility without executing external commands."""

    if os_name is None:
        os_name = platform.system()

    specs = list_check_specs()
    check_ids = tuple(spec.check_id for spec in specs)

    if (
        len(set(check_ids)) != len(check_ids)
        or set(check_ids) != set(CHECK_COMMANDS)
    ):
        raise ValueError(
            "Scanner registry and dependency catalog differ"
        )

    if os_name != "Linux":
        rows = tuple(
            CheckDependencyDiagnostic(
                spec.check_id,
                CHECK_COMMANDS[spec.check_id],
                (),
                (),
                "not_applicable",
            )
            for spec in specs
        )

        return CompatibilityDiagnostics(
            os_name,
            "unknown",
            "unknown",
            "not_applicable",
            rows,
        )

    profile = identify_distribution(os_name)

    # Preserve registry order and inspect each unique command once.
    commands = tuple(dict.fromkeys(
        command
        for spec in specs
        for command in CHECK_COMMANDS[spec.check_id]
    ))

    visible = {
        command: shutil.which(command) is not None
        for command in commands
    }

    rows = []

    for spec in specs:
        required = CHECK_COMMANDS[spec.check_id]

        found = tuple(
            command for command in required
            if visible[command]
        )

        missing = tuple(
            command for command in required
            if not visible[command]
        )

        if not missing:
            status = "all_visible"
        elif not found:
            status = "none_visible"
        else:
            status = "partial_visibility"

        rows.append(
            CheckDependencyDiagnostic(
                spec.check_id,
                required,
                found,
                missing,
                status,
            )
        )

    return CompatibilityDiagnostics(
        os_name,
        profile.distro_id,
        profile.family_hint,
        profile.detection_status,
        tuple(rows),
    )
