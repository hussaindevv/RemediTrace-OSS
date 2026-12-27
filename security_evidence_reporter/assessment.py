"""Create an offline, read-only assessment of the current computer."""

from datetime import datetime, timezone
import platform
from uuid import uuid4

from security_evidence_reporter.checks.firewall import check_firewalld
from security_evidence_reporter.checks.encryption import check_encryption
from security_evidence_reporter.checks.ssh import check_ssh
from security_evidence_reporter.checks.selinux import check_selinux
from security_evidence_reporter.checks.firewall_config import check_firewall_config
from security_evidence_reporter.checks.ssh_inspection import check_ssh_inspection
from security_evidence_reporter.check_registry import list_check_specs, resolve_check
from security_evidence_reporter.models import Finding, Status
from security_evidence_reporter.scan_budget import (
    DEFAULT_SCAN_BUDGET_SECONDS, budget_expired, scan_budget,
)


def _budget_finding(spec, *, started):
    return Finding(
        check_id=spec.check_id,
        title=spec.title,
        status=Status.UNKNOWN,
        summary=(
            "Scanner execution budget expired during this check; its "
            "observations were discarded."
            if started else
            "Scanner execution budget expired before this check started."
        ),
        evidence={"scan_budget_status": (
            "expired_during_check" if started else "not_started"
        )},
        recommendation="Repeat the assessment when local system queries are responsive.",
    )


def _run_registered_checks(os_name: str):
    """Run approved scanners in registry order.

    Existing scanner aliases remain available for older tests
    and integrations that patch assessment-level functions.

    New registered checks can resolve directly from their
    approved scanner modules without additional imports here.
    """
    findings = []

    for spec in list_check_specs():
        # Enforce approved registry membership and validate
        # the scanner's declared identity before execution.
        approved_scanner = resolve_check(spec)

        # Preserve compatibility with assessment-level test mocks.
        legacy_scanner = globals().get(spec.function_name)
        scanner = (
            approved_scanner
            if legacy_scanner is None
            else legacy_scanner
        )

        if not callable(scanner):
            raise TypeError(
                "Registered scanner is not callable"
            )

        # Unsupported operating systems retain their NOT_APPLICABLE result.
        uses_budget = os_name in spec.supported_os
        if uses_budget and budget_expired():
            findings.append(_budget_finding(spec, started=False))
            continue

        finding = scanner(os_name)
        if uses_budget and budget_expired():
            # Never expose a verdict or typed fact from an unfinished check.
            finding = _budget_finding(spec, started=True)
        findings.append(finding)

    return findings

def create_assessment(*, budget_seconds=DEFAULT_SCAN_BUDGET_SECONDS) -> dict:
    """Collect findings under a shared, cooperative scanner time budget."""
    os_name = platform.system()
    with scan_budget(budget_seconds):
        findings = _run_registered_checks(os_name)

    return {
        "schema_version": 1,
        "assessment_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "system": {
            "os": os_name,
            "release": platform.release(),
            "architecture": platform.machine(),
            "hostname": platform.node(),
        },
        "findings": [finding.to_dict() for finding in findings],
    }
