"""Strict fingerprint-checked comparison of saved observations.

A matching SHA-256 sidecar establishes consistency with the stored
hash, not authorship, authenticity, or trusted provenance.

This module never writes assessment files or modifies system settings.
"""

from pathlib import Path

from security_evidence_reporter.observation_bridge import (
    compare_assessment_observations,
)
from security_evidence_reporter.verified_loader import load_verified


CHANGE_TYPES = ("added", "removed", "changed", "unchanged")


def _load_strict(path: Path, label: str):
    loaded = load_verified(Path(path))

    if loaded.fingerprint_status != "match":
        raise ValueError(
            f"{label} assessment lacks a matching SHA-256 fingerprint. "
            "Strict comparison refused; original evidence was not changed."
        )

    return loaded


def compare_saved_assessment_observations(
    before_path: Path,
    after_path: Path,
) -> dict:
    """Compare two saved assessments only after fingerprint checks.

    Missing fingerprints are rejected. Malformed or mismatched
    fingerprints are rejected by load_verified.

    The existing comparison layer checks system identity and time order.
    """

    before = _load_strict(before_path, "Before")
    after = _load_strict(after_path, "After")

    result = compare_assessment_observations(
        before.assessment,
        after.assessment,
    )

    counts = {name: 0 for name in CHANGE_TYPES}

    for change in result["observation_changes"]:
        counts[change["change_type"]] += 1

    return {
        **result,
        "fingerprint_status": {
            "before": before.fingerprint_status,
            "after": after.fingerprint_status,
        },
        "change_counts": counts,
        "interpretation": (
            "Observed differences are not proof of improved security. "
            "SHA-256 sidecars do not authenticate evidence origin."
        ),
    }
