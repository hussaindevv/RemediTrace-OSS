"""Local SHA-256 fingerprints for saved assessment files.

A hash match means that the JSON's bytes match the adjacent fingerprint.
The fingerprint is NOT a signature, provenance proof, or trusted timestamp.
Anyone with write access to both files can replace both consistently.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path


HEX_DIGEST = re.compile(rb"[0-9a-f]{64}\n?")
MAX_HASH_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class IntegrityResult:
    status: str
    message: str
    actual_sha256: str | None = None
    expected_sha256: str | None = None


def fingerprint_path(assessment_path: Path) -> Path:
    """Use a recognizable sibling file: assessment-....json.sha256."""
    path = Path(assessment_path)
    return path.with_name(path.name + ".sha256")


def read_regular_bytes(path: Path, maximum: int) -> bytes:
    """Read a bounded regular file; never block opening a FIFO on Linux."""
    path = Path(path)
    if path.is_symlink():
        raise OSError(f"Symlink input is not supported: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"Expected a regular file: {path.name}")
        if info.st_size > maximum:
            raise ValueError(f"File exceeds size limit: {path.name}")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            content = source.read(maximum + 1)
    finally:
        os.close(descriptor)
    if len(content) > maximum:
        raise ValueError(f"File exceeds size limit: {path.name}")
    return content


def sha256_file(path: Path) -> str:
    """Hash the exact bytes of a bounded regular evidence file."""
    return hashlib.sha256(read_regular_bytes(path, MAX_HASH_BYTES)).hexdigest()


def create_fingerprint(assessment_path: Path) -> Path:
    """Create a fingerprint, never overwriting an existing one.

    Existing old assessments can be fingerprinted explicitly, but this merely
    establishes a baseline *now* and cannot establish their earlier history.
    """
    assessment_path = Path(assessment_path)
    if assessment_path.suffix.lower() != ".json":
        raise ValueError("A saved assessment must have a .json extension")
    expected = sha256_file(assessment_path)
    destination = fingerprint_path(assessment_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(expected + "\n")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return destination


def verify_fingerprint(assessment_path: Path) -> IntegrityResult:
    """Compare the JSON bytes against a separately saved SHA-256 fingerprint."""
    assessment_path = Path(assessment_path)
    try:
        actual = sha256_file(assessment_path)
    except (OSError, ValueError) as exc:
        return IntegrityResult("unreadable", f"Cannot read assessment: {exc}")
    return _verify_digest(assessment_path, actual)


def verify_snapshot_fingerprint(assessment_path: Path, snapshot: bytes) -> IntegrityResult:
    """Compare an already-read immutable snapshot with its recorded sidecar."""
    if len(snapshot) > MAX_HASH_BYTES:
        return IntegrityResult("unreadable", "Assessment exceeds the size limit.")
    return _verify_digest(Path(assessment_path), hashlib.sha256(snapshot).hexdigest())


def _verify_digest(assessment_path: Path, actual: str) -> IntegrityResult:
    fingerprint = fingerprint_path(assessment_path)
    try:
        stored = read_regular_bytes(fingerprint, 128)
    except FileNotFoundError:
        return IntegrityResult(
            "missing", "No fingerprint exists (older assessments remain usable).",
            actual_sha256=actual,
        )
    except ValueError:
        return IntegrityResult(
            "invalid_manifest", "Fingerprint exceeds the size limit.",
            actual_sha256=actual,
        )
    except OSError as exc:
        return IntegrityResult(
            "unreadable", f"Cannot read fingerprint: {exc}",
            actual_sha256=actual,
        )

    if HEX_DIGEST.fullmatch(stored) is None:
        return IntegrityResult(
            "invalid_manifest", "Fingerprint contains an invalid SHA-256 value.",
            actual_sha256=actual,
        )

    expected = stored.decode("ascii").strip()
    if expected != actual:
        return IntegrityResult(
            "mismatch", "Saved assessment differs from its recorded fingerprint.",
            actual_sha256=actual, expected_sha256=expected,
        )
    return IntegrityResult(
        "match", "Assessment bytes match their recorded SHA-256 fingerprint.",
        actual_sha256=actual, expected_sha256=expected,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fingerprint a local assessment or check its recorded SHA-256."
    )
    commands = parser.add_subparsers(dest="action", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("assessment", type=Path)
    verify.add_argument("--strict", action="store_true",
                        help="Return nonzero when a fingerprint is absent")
    commands.add_parser("fingerprint").add_argument("assessment", type=Path)
    args = parser.parse_args()

    if args.action == "fingerprint":
        try:
            result_path = create_fingerprint(args.assessment)
        except (OSError, ValueError) as exc:
            parser.exit(2, f"Could not create fingerprint: {exc}\n")
        print(f"Fingerprint saved: {result_path.resolve()}")
        print("This records the current bytes; it is not a digital signature.")
        return

    result = verify_fingerprint(args.assessment)
    print(f"Integrity: {result.status.upper().replace('_', ' ')}")
    print(result.message)
    if result.actual_sha256:
        print(f"Current SHA-256: {result.actual_sha256}")
    if result.expected_sha256:
        print(f"Recorded SHA-256: {result.expected_sha256}")
    if result.status == "match":
        print("Note: a hash match does not establish the file's author or authenticity.")
    elif result.status in ("mismatch", "invalid_manifest", "unreadable"):
        parser.exit(1)
    elif result.status == "missing" and args.strict:
        parser.exit(1)


if __name__ == "__main__":
    main()
