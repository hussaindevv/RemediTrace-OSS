"""Optional, non-destructive import of legacy project-folder assessments.

Migrate only valid verified JSON byte snapshots and their sidecar bytes.
No source files are changed or deleted; no existing destination is replaced.
Dry-run is the default and does not create directories.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from security_evidence_reporter.paths import assessments_directory, ensure_private_directory
from security_evidence_reporter.integrity import fingerprint_path
from security_evidence_reporter.verified_loader import load_verified


@dataclass(frozen=True)
class MigrationSummary:
    found: int = 0
    eligible: int = 0
    copied: int = 0
    already_present: int = 0
    conflicts: int = 0
    rejected: int = 0
    dry_run: bool = True


def _install_exclusive(target: Path, data: bytes) -> None:
    """Commit fully written temporary bytes only if destination is absent."""
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".remeditrace-copy-",
                                         suffix=".tmp", delete=False) as output:
            temp = Path(output.name)
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        # Hard-link is intentionally exclusive: an existing target triggers EEXIST.
        # Atomic on local filesystems; no pre-existing evidence is overwritten.
        os.link(temp, target, follow_symlinks=False)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def migrate_legacy_assessments(legacy_dir: Path, *, apply: bool = False,
                               destination: Path | None = None) -> MigrationSummary:
    """Preview or copy assessments; never move, rename or create sidecars.

    If the source has no sidecar, the copy also remains explicitly legacy.
    A present invalid or mismatching sidecar is rejected by load_verified.
    Conflicting names/bytes at the destination block a copy (never overwrite).
    """
    source = Path(legacy_dir)
    target_dir = Path(destination) if destination is not None else assessments_directory()
    if source.absolute() == target_dir.absolute():
        raise ValueError("Legacy and new directories must be different")
    if source.is_symlink() or target_dir.is_symlink():
        raise ValueError("Symlink directories are not valid migration endpoints")
    if not source.exists():
        return MigrationSummary(dry_run=not apply)
    if not source.is_dir():
        raise ValueError(f"Not a legacy assessment directory: {source}")
    # Custom destination is for explicit programmatic/test usage; still no overwrite.
    counts = {"found": 0, "eligible": 0, "copied": 0,
              "already_present": 0, "conflicts": 0, "rejected": 0}
    for candidate in sorted(source.glob("assessment-*.json")):
        counts["found"] += 1
        try:
            snapshot = load_verified(candidate)
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            counts["rejected"] += 1
            continue
        output = target_dir / candidate.name
        output_sidecar = fingerprint_path(output)
        # Do not treat a broken destination symlink as an absent file.
        if output.is_symlink() or output_sidecar.is_symlink():
            counts["conflicts"] += 1
            continue
        if output.exists() or output_sidecar.exists():
            try:
                current = load_verified(output)
                same = current.raw_bytes == snapshot.raw_bytes
                if snapshot.sidecar_bytes is not None:
                    same = same and current.sidecar_bytes == snapshot.sidecar_bytes
                # A source without sidecar can have its missing sidecar
                # added by a separate later operation; don't call that a conflict.
            except (OSError, ValueError, TypeError, KeyError, UnicodeError):
                same = False
            counts["already_present" if same else "conflicts"] += 1
            continue
        counts["eligible"] += 1
        if not apply:
            continue
        if destination is None:
            ensure_private_directory(target_dir)
        else:
            target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        made = []
        try:
            _install_exclusive(output, snapshot.raw_bytes)
            made.append(output)
            if snapshot.sidecar_bytes is not None:
                _install_exclusive(output_sidecar, snapshot.sidecar_bytes)
                made.append(output_sidecar)
            copied = load_verified(output)
            if (copied.raw_bytes != snapshot.raw_bytes or
                copied.sidecar_bytes != snapshot.sidecar_bytes):
                raise ValueError("Copied assessment does not match its source snapshot")
        except (OSError, ValueError) as exc:
            for artifact in reversed(made):
                artifact.unlink(missing_ok=True)
            # For unexpected filesystem errors, stop rather than silently
            # proceeding with potentially incomplete evidence copies.
            raise OSError(f"Migration stopped while copying {candidate.name}: {exc}") from exc
        counts["copied"] += 1
    return MigrationSummary(**counts, dry_run=not apply)
