"""Evaluate fingerprint-checked saved assessments against typed policies.

No scanning, writing, uploading or evidence-origin authentication.
Missing or mismatched SHA-256 fingerprints fail closed.
"""

from dataclasses import dataclass
from pathlib import Path

from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.scanner_policy_preview import (
    evaluate_assessment_preview,
    ScannerPolicyPreview,
)


@dataclass(frozen=True)
class VerifiedHistoricalPreview:
    fingerprint_status: str
    authenticity_status: str
    preview: ScannerPolicyPreview


def evaluate_verified_saved_assessment(path, rules):
    """Evaluate only the assessment returned by the verified loader.

    A matching sidecar establishes file consistency, not origin.
    Never reopen the JSON separately after verification.
    """
    loaded = load_verified(Path(path))

    if loaded.fingerprint_status != "match":
        raise ValueError(
            "Saved assessment has no matching SHA-256 "
            "fingerprint. Policy evaluation refused."
        )

    preview = evaluate_assessment_preview(
        loaded.assessment,
        rules,
    )

    return VerifiedHistoricalPreview(
        fingerprint_status="match",
        authenticity_status="not_verified",
        preview=preview,
    )
