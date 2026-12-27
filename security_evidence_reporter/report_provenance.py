"""Presentation-only source snapshot identification for unsigned PDF reports."""
import hashlib
import json
import re

from security_evidence_reporter.validation import decode_assessment_json
from security_evidence_reporter.verified_loader import VerifiedAssessment, MAX_ASSESSMENT_BYTES

PDF_ASSURANCE = (
    "Source JSON fingerprints identify local byte consistency only. "
    "They do not verify this PDF, authenticate the evidence, or establish a trusted time. "
    "This PDF is not digitally signed."
)


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)


def describe_source(assessment, snapshot=None):
    """Return the rendered assessment and truthful, path-free source labels.

    Revalidate the exact bytes and sidecar from the supplied snapshot. This does
    not reread a path or imply that an earlier fingerprint remains current.
    """
    if snapshot is None:
        return assessment, (
            "Source JSON SHA-256: unavailable (no original byte snapshot supplied).",
            "Source fingerprint at export: unavailable (not checked).",
        )
    if not isinstance(snapshot, VerifiedAssessment):
        raise ValueError("Expected a verified-loader source snapshot")
    raw = snapshot.raw_bytes
    if not isinstance(raw, bytes) or len(raw) > MAX_ASSESSMENT_BYTES:
        raise ValueError("Invalid source snapshot bytes")
    decoded = decode_assessment_json(raw)
    if (_canonical(decoded) != _canonical(assessment)
            or _canonical(decoded) != _canonical(snapshot.assessment)):
        raise ValueError("Source snapshot differs from report assessment")
    digest = hashlib.sha256(raw).hexdigest()
    sidecar = snapshot.sidecar_bytes
    if sidecar is None and snapshot.fingerprint_status == "missing":
        disposition = "MISSING (no pre-existing fingerprint baseline)."
    elif (snapshot.fingerprint_status == "match" and isinstance(sidecar, bytes)
          and re.fullmatch(rb"[0-9a-f]{64}\n?", sidecar)
          and sidecar.rstrip(b"\n") == digest.encode("ascii")):
        disposition = "MATCH (source JSON bytes match the recorded fingerprint)."
    else:
        raise ValueError("Source snapshot fingerprint is inconsistent")
    return decoded, (
        "Source JSON SHA-256: " + digest,
        "Source fingerprint at export: " + disposition,
    )
