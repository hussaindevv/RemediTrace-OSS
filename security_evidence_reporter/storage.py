"""Publish complete private assessment pairs without replacing earlier evidence."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from security_evidence_reporter.integrity import MAX_HASH_BYTES, fingerprint_path


def _temporary_file(directory, data):
    """Prepare and sync private bytes before exposing a final filename."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".remeditrace-assessment-", suffix=".tmp",
            dir=directory, delete=False,
        ) as stream:
            path = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return path
    except BaseException:
        if path is not None:
            path.unlink(missing_ok=True)
        raise


def _require_absent(path):
    # lstat also detects dangling symlinks.
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise FileExistsError(f"Assessment output already exists: {path.name}")


def save_assessment(assessment: dict, output_dir: Path) -> Path:
    """Publish a fingerprint first and the complete JSON last.

    On a local filesystem supporting hard links and directory fsync, a process
    interruption may leave an orphan fingerprint or hidden temporary files,
    but never publishes a partial JSON or a JSON ahead of its fingerprint.
    Final names are never automatically removed, even if a later operation
    fails. Do not retry by deleting an orphan; use a new assessment ID.
    This is not a two-file atomic transaction or a power-loss guarantee on
    every filesystem. The output directory must be controlled by the caller.
    """
    created = assessment["created_at"][:19].replace(":", "").replace("-", "")
    short_id = assessment["assessment_id"].split("-")[0]
    name = f"assessment-{created}-{short_id}.json"
    if (not created or not short_id or len(name.encode("utf-8")) > 200
            or any(c in "/\\" or ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError("Unsafe assessment output filename")
    raw = (json.dumps(assessment, indent=2, ensure_ascii=False, allow_nan=False)
           + "\n").encode("utf-8")
    if len(raw) > MAX_HASH_BYTES:
        raise ValueError("Assessment exceeds the size limit")
    digest = hashlib.sha256(raw).hexdigest().encode("ascii") + b"\n"

    output_dir = Path(output_dir)
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = output_dir / name
    sidecar = fingerprint_path(destination)
    _require_absent(destination)
    _require_absent(sidecar)

    temporary = []
    directory_fd = os.open(output_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        temporary.append(_temporary_file(output_dir, raw))
        temporary.append(_temporary_file(output_dir, digest))
        # No final JSON is visible until a complete fingerprint is published.
        # Exclusive hard links also arbitrate concurrent saves of the same ID.
        _require_absent(destination)
        os.link(temporary[1], sidecar, follow_symlinks=False)
        os.fsync(directory_fd)
        os.link(temporary[0], destination, follow_symlinks=False)
        os.fsync(directory_fd)
    finally:
        try:
            for path in temporary:
                path.unlink(missing_ok=True)
        finally:
            os.close(directory_fd)
    return destination
