"""Central catalog of RemediTrace's built-in security checks.

Session 23A: registry prototype only.
Existing assessment execution remains unchanged.
"""

from dataclasses import dataclass
from importlib import import_module


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    title: str
    module_path: str
    function_name: str
    supported_os: tuple[str, ...] = ("Linux",)


CHECK_SPECS = (
    CheckSpec(
        "linux.firewalld.service",
        "Firewall service",
        "security_evidence_reporter.checks.firewall",
        "check_firewalld",
    ),
    CheckSpec(
        "linux.disk.luks_presence",
        "LUKS encryption",
        "security_evidence_reporter.checks.encryption",
        "check_encryption",
    ),
    CheckSpec(
        "linux.ssh.server_state",
        "OpenSSH service",
        "security_evidence_reporter.checks.ssh",
        "check_ssh",
    ),
    CheckSpec(
        "linux.selinux.enforcement",
        "SELinux enforcement",
        "security_evidence_reporter.checks.selinux",
        "check_selinux",
    ),
    CheckSpec(
        "linux.firewalld.runtime_zones",
        "Firewall runtime zones",
        "security_evidence_reporter.checks.firewall_config",
        "check_firewall_config",
    ),
    CheckSpec(
        "linux.ssh.exposure_configuration",
        "OpenSSH configuration",
        "security_evidence_reporter.checks.ssh_inspection",
        "check_ssh_inspection",
    ),
)


def list_check_specs() -> tuple[CheckSpec, ...]:
    """Return the immutable ordered registry."""
    return CHECK_SPECS


def get_check_spec(check_id: str) -> CheckSpec:
    """Find a registered check or reject an unknown ID."""
    for spec in CHECK_SPECS:
        if spec.check_id == check_id:
            return spec

    raise KeyError("Unknown security check ID")


def resolve_check(spec: CheckSpec):
    """Resolve only approved built-in scanners.

    Importing a scanner does not execute a security scan.
    """
    if type(spec) is not CheckSpec or spec not in CHECK_SPECS:
        raise ValueError("Unregistered security check")

    module = import_module(spec.module_path)

    if getattr(module, "CHECK_ID", None) != spec.check_id:
        raise ValueError(
            "Registry ID differs from scanner CHECK_ID"
        )

    function = getattr(module, spec.function_name, None)

    if not callable(function):
        raise TypeError("Registered scanner is not callable")

    return function


def registry_summary() -> dict:
    """Return nonsensitive registry metadata."""
    return {
        "total_checks": len(CHECK_SPECS),
        "check_ids": [spec.check_id for spec in CHECK_SPECS],
        "platforms": sorted({
            platform
            for spec in CHECK_SPECS
            for platform in spec.supported_os
        }),
    }
