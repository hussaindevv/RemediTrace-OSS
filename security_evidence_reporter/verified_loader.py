"""Single bounded, fingerprint-aware read path for saved RemediTrace evidence.

Legacy assessments without a .sha256 sidecar remain readable, but are explicitly
marked 'missing'; a missing sidecar is not a successful integrity verification.
SHA-256 sidecars are local change detectors, not signatures or proof of origin.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from security_evidence_reporter.integrity import fingerprint_path, read_regular_bytes
from security_evidence_reporter.validation import decode_assessment_json

MAX_ASSESSMENT_BYTES = 16 * 1024 * 1024
MAX_FINGERPRINT_BYTES = 128
_DIGEST = re.compile(rb"[0-9a-f]{64}\n?")


@dataclass(frozen=True)
class VerifiedAssessment:
    """A single saved JSON byte snapshot and its integrity classification."""

    assessment: dict
    raw_bytes: bytes
    sidecar_bytes: bytes | None
    fingerprint_status: str  # 'match' or 'missing' only; other states raise.


def _read_bounded(path: Path, limit: int) -> bytes:
    """Reject symlinks and read a bounded snapshot; never write the source."""
    try:
        return read_regular_bytes(path, limit)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ValueError(f"Cannot read {path.name}: {exc}") from exc


def load_verified(assessment_path: Path) -> VerifiedAssessment:
    """Read and schema-validate the *same bytes* checked against their sidecar.

    A present but invalid, unreadable, or mismatched fingerprint is fatal. A
    missing fingerprint is tolerated for backward compatibility and reflected
    in the result, never silently represented as verified. No files are edited.
    """
    path = Path(assessment_path)
    if path.suffix.lower() != ".json":
        raise ValueError("Expected a saved assessment .json file")

    try:
        content = _read_bounded(path, MAX_ASSESSMENT_BYTES)
    except FileNotFoundError as exc:
        raise ValueError(f"Cannot read assessment: {path.name} does not exist") from exc
    sidecar = fingerprint_path(path)
    sidecar_data = None
    fingerprint_status = "missing"

    # Do not use exists(): a broken symlink must not count as missing evidence.
    if sidecar.is_symlink():
        raise ValueError(f"Symlink fingerprint is not supported: {sidecar.name}")
    try:
        sidecar_data = _read_bounded(sidecar, MAX_FINGERPRINT_BYTES)
    except FileNotFoundError:
        # Only genuine absence is legacy; permission failures stay fatal.
        pass
    else:
        if _DIGEST.fullmatch(sidecar_data) is None:
            raise ValueError(f"Invalid SHA-256 fingerprint: {sidecar.name}")
        recorded = sidecar_data.decode("ascii").strip()
        actual = hashlib.sha256(content).hexdigest()
        if recorded != actual:
            raise ValueError(f"Fingerprint mismatch: {path.name}; action refused")
        fingerprint_status = "match"

    data = decode_assessment_json(content)
    return VerifiedAssessment(
        assessment=data,
        raw_bytes=content,
        sidecar_bytes=sidecar_data,
        fingerprint_status=fingerprint_status,
    )
