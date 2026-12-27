"""Read-only verification summaries for local security assessments.

SHA-256 files are local change detectors, not signatures, trusted timestamps,
proof of scan origin, or evidence that the security findings are correct.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import dataclass
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from security_evidence_reporter.validation import decode_assessment_json
from security_evidence_reporter.storage_listing import assessment_paths
from security_evidence_reporter.integrity import (create_fingerprint, IntegrityResult,
    verify_snapshot_fingerprint, read_regular_bytes)

MAX_SCHEMA_BYTES = 16 * 1024 * 1024


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class VerificationRecord:
    source: Path
    checked_at_utc: str
    file_size_bytes: int | None
    fingerprint_status: str
    fingerprint_message: str
    recorded_sha256: str | None
    current_sha256: str | None
    schema_status: str
    schema_message: str

    @property
    def has_problem(self) -> bool:
        return (
            self.fingerprint_status in {"mismatch", "invalid_manifest", "unreadable"}
            or self.schema_status != "valid"
        )

    def to_export_dict(self) -> dict:
        """Export only the basename, avoiding accidental disclosure of home paths."""
        return {
            "record_format": "ser-local-verification-v1",
            "checked_at_utc": self.checked_at_utc,
            "assessment_filename": self.source.name,
            "file_size_bytes": self.file_size_bytes,
            "fingerprint": {
                "status": self.fingerprint_status,
                "message": {
                    "match": "Recorded fingerprint matches.",
                    "missing": "No recorded fingerprint.",
                    "mismatch": "Recorded fingerprint does not match.",
                    "invalid_manifest": "Recorded fingerprint is invalid.",
                    "unreadable": "Assessment or fingerprint could not be read.",
                }.get(self.fingerprint_status, "Fingerprint result unavailable."),
                "recorded_sha256": self.recorded_sha256,
                "current_sha256": self.current_sha256,
            },
            "assessment_schema": {
                "status": self.schema_status,
                "message": {
                    "valid": "Assessment schema is valid.",
                    "invalid": "Assessment schema could not be validated.",
                    "unchecked": "Assessment schema was not checked.",
                }.get(self.schema_status, "Schema result unavailable."),
            },
            "limitations": (
                "A matching SHA-256 value only shows that the local assessment bytes "
                "match the adjacent fingerprint at checking time. It does not "
                "authenticate the author, collection time, source system, or "
                "security findings. Both files can be replaced together. "
                "This exported record is not digitally signed."
            ),
        }


def inspect_assessment(path: Path) -> VerificationRecord:
    """Check both file fingerprint and assessment schema without changing files."""
    path = Path(path)
    size = None
    try:
        snapshot = read_regular_bytes(path, MAX_SCHEMA_BYTES)
    except ValueError:
        integrity = IntegrityResult("unreadable", "Assessment exceeds the size limit.")
        schema_status, schema_message = "unchecked", "File exceeds the 16 MiB JSON validation limit."
    except OSError as exc:
        integrity = IntegrityResult("unreadable", f"Cannot read assessment: {exc}")
        schema_status, schema_message = "invalid", "Assessment could not be read."
    else:
        size = len(snapshot)
        integrity = verify_snapshot_fingerprint(path, snapshot)
        # Schema and digest now describe the same bytes, including invalid JSON.
        try:
            decode_assessment_json(snapshot)
            schema_status, schema_message = "valid", "Assessment JSON schema is valid."
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError) as exc:
            schema_status, schema_message = "invalid", f"Assessment could not be validated: {exc}"

    return VerificationRecord(
        source=path,
        checked_at_utc=utc_timestamp(),
        file_size_bytes=size,
        fingerprint_status=integrity.status,
        fingerprint_message=integrity.message,
        recorded_sha256=integrity.expected_sha256,
        current_sha256=integrity.actual_sha256,
        schema_status=schema_status,
        schema_message=schema_message,
    )


def list_verification_records(directory: Path | Iterable[Path], limit: int = 100) -> list[VerificationRecord]:
    """Include malformed assessment JSON files so users can diagnose them."""
    if limit < 0:
        raise ValueError("Verification limit cannot be negative")
    if limit == 0:
        return []
    records = []
    seen = set()
    for path in assessment_paths(directory):
        record = inspect_assessment(path)
        identity = (path.name, record.current_sha256, record.recorded_sha256,
                    record.fingerprint_status, record.schema_status)
        if identity in seen:
            continue
        seen.add(identity)
        records.append(record)
        if len(records) >= limit:
            break
    return records


def export_verification_record(assessment_path: Path, output_dir: Path) -> Path:
    """Export a *fresh* verification snapshot; never modify the assessment."""
    record = inspect_assessment(assessment_path)
    output_dir = Path(output_dir)
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    name = f"verification-{record.source.stem}-{suffix}.json"
    destination = output_dir / name
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(record.to_export_dict(), output, ensure_ascii=False, indent=2)
            output.write("\n")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return destination


def run_safe_tamper_demo() -> dict:
    """Demonstrate a hash mismatch on a disposable file in temporary storage.

    Does not read, modify, or create fingerprints for any real assessment.
    """
    sample = {
        "schema_version": 1,
        "assessment_id": "disposable-verification-demo",
        "created_at": "2026-11-05T00:00:00+00:00",
        "system": {"os": "Linux", "hostname": "demo-only"},
        "findings": [{"check_id": "demo.condition", "status": "pass", "evidence": {}}],
    }
    with tempfile.TemporaryDirectory(prefix="ser-verification-demo-") as folder:
        path = Path(folder) / "assessment-demo.json"
        path.write_text(json.dumps(sample, indent=2) + "\n", encoding="utf-8")
        create_fingerprint(path)
        before = inspect_assessment(path)
        sample["findings"][0]["status"] = "warning"
        path.write_text(json.dumps(sample, indent=2) + "\n", encoding="utf-8")
        after = inspect_assessment(path)
        return {
            "before_fingerprint": before.fingerprint_status,
            "before_schema": before.schema_status,
            "after_fingerprint": after.fingerprint_status,
            "after_schema": after.schema_status,
            "explanation": (
                "A disposable, valid JSON assessment was fingerprinted, then its "
                "status was changed without updating its fingerprint. "
                "All temporary demo files have been discarded."
            ),
        }
