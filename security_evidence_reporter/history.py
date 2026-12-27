"""List and safely reopen previously saved security assessments."""

from dataclasses import dataclass
import hashlib
from collections.abc import Iterable
from pathlib import Path

from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.storage_listing import assessment_paths


@dataclass(frozen=True)
class AssessmentHistoryEntry:
    """A compact summary of one validated, saved assessment."""

    path: Path
    created_at: str
    hostname: str
    assessment_id: str
    checks: int
    passed: int
    attention: int
    unverified: int


def load_saved_assessment(path: Path) -> dict:
    """Read and validate a saved assessment, without modifying it."""

    return load_verified(path).assessment


def list_saved_assessments(
    directory: Path | Iterable[Path], limit: int = 100
) -> tuple[list[AssessmentHistoryEntry], int]:
    """Return up to ``limit`` valid entries (newest filenames first).

    Across folders, prefer a fingerprint-matched copy of identical bytes.
    If a snapshot has multiple valid copies in any one folder, preserve all
    its rows: there is no unambiguous one-to-one migration mapping.
    Different bytes are always separate, even when assessment IDs agree.

    Multiple-folder searches inspect all candidates before applying the limit;
    the skipped count then includes rejected candidates beyond that limit.
    Single-folder searches retain the previous early-stop behavior.
    """
    if limit < 0:
        raise ValueError("History limit cannot be negative")
    if limit == 0:
        return [], 0

    paths = assessment_paths(directory)
    multiple_folders = len({path.parent for path in paths}) > 1
    entries = []
    skipped = 0
    groups = {}

    for index, path in enumerate(paths):
        if not multiple_folders and len(entries) >= limit:
            break
        try:
            loaded = load_verified(path)
            assessment = loaded.assessment
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            skipped += 1
            continue

        findings = assessment["findings"]
        statuses = [finding["status"] for finding in findings]
        entry = AssessmentHistoryEntry(
            path=path,
            created_at=assessment["created_at"],
            hostname=assessment["system"]["hostname"],
            assessment_id=assessment["assessment_id"],
            checks=len(findings),
            passed=statuses.count("pass"),
            attention=statuses.count("warning") + statuses.count("fail"),
            unverified=statuses.count("unknown") + statuses.count("not_applicable"),
        )
        if not multiple_folders:
            entries.append(entry)
            continue
        identity = (assessment["assessment_id"], hashlib.sha256(loaded.raw_bytes).hexdigest())
        groups.setdefault(identity, []).append((index, entry, loaded.fingerprint_status))

    if multiple_folders:
        selected = []
        for copies in groups.values():
            folders = {entry.path.parent for _, entry, _ in copies}
            if len(folders) < len(copies):
                # Ambiguous same-folder duplicates must not be silently hidden.
                selected.extend(copies)
            else:
                # The first match wins; otherwise preserve stable listing priority.
                selected.append(next((copy for copy in copies if copy[2] == "match"), copies[0]))
        selected.sort(key=lambda copy: copy[0])
        entries = [entry for _, entry, _ in selected[:limit]]
    return entries, skipped
