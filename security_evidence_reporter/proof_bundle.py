"""Portable, self-checking local evidence packages (not digital signatures).

Packages contain two original assessment byte snapshots, optional existing SHA-256
sidecars, a derived change report, a PDF and a manifest of packaged file hashes.
Verification checks internal consistency, NOT authorship, provenance, scan truth,
or a trusted creation time. Anyone who can replace the whole ZIP can rebuild it.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

from security_evidence_reporter.comparison_summary import build_comparison_summary
from security_evidence_reporter.integrity import fingerprint_path, read_regular_bytes
from security_evidence_reporter.validation import decode_strict_json, decode_assessment_json
from security_evidence_reporter.verified_loader import load_verified, VerifiedAssessment
from security_evidence_reporter.comparison_report import generate_comparison_pdf

FORMAT = "ser-local-proof-bundle-v1"
MAX_ASSESSMENT = 16 * 1024 * 1024
MAX_PACKAGE_FILE = 24 * 1024 * 1024
MAX_PACKAGE_TOTAL = 80 * 1024 * 1024
MAX_ZIP_BYTES = 80 * 1024 * 1024
MAX_ZIP_ENTRIES = 8
MAX_MANIFEST = 128 * 1024
MAX_README = 32 * 1024
DIGEST_PATTERN = re.compile(rb"[0-9a-f]{64}\n?")
FIXED_FILES = {
    "assessments/before.json", "assessments/after.json",
    "comparison/comparison.json", "reports/comparison.pdf", "README.txt",
}
SIDECARS = {
    "assessments/before.json.sha256", "assessments/after.json.sha256"
}


def _encode_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded(path: Path, maximum: int) -> bytes:
    if path.is_symlink():
        raise ValueError(f"Symlink input not supported: {path.name}")
    try:
        with path.open("rb") as source:
            content = source.read(maximum + 1)
    except OSError as exc:
        raise ValueError(f"Cannot read {path.name}: {exc}") from exc
    if len(content) > maximum:
        raise ValueError(f"File exceeds size limit: {path.name}")
    return content


def _source_snapshot(path: Path) -> tuple[bytes, dict, bytes | None, str]:
    """Use the same trusted loader as the CLI, GUI and saved history."""
    saved = load_verified(path)
    return (
        saved.raw_bytes,
        saved.assessment,
        saved.sidecar_bytes,
        saved.fingerprint_status,
    )

def _allowed_entry_limit(name: str) -> int:
    """Resource limits are specific to each known package member."""
    if name in {"assessments/before.json", "assessments/after.json"}:
        return MAX_ASSESSMENT
    if name in SIDECARS:
        return 128
    if name == "manifest.json":
        return MAX_MANIFEST
    if name == "README.txt":
        return MAX_README
    if name == "comparison/comparison.json":
        return MAX_ASSESSMENT
    if name == "reports/comparison.pdf":
        return MAX_PACKAGE_FILE
    raise ValueError(f"Unexpected ZIP member: {name}")


def _safe_zip_member(info: zipfile.ZipInfo) -> None:
    """Reject special files and unsupported ZIP features without extracting."""
    name = info.filename
    limit = _allowed_entry_limit(name)
    if info.is_dir() or info.file_size < 0 or info.file_size > limit:
        raise ValueError(f"Invalid ZIP member type or size: {name}")
    if info.flag_bits & 0x1:
        raise ValueError(f"Encrypted ZIP member is not supported: {name}")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ValueError(f"Unsupported ZIP compression: {name}")
    if info.create_system == 3:
        unix_mode = info.external_attr >> 16
        kind = stat.S_IFMT(unix_mode)
        if kind not in (0, stat.S_IFREG):
            raise ValueError(f"ZIP contains a special file: {name}")


def _publish_zip_exclusively(output_path: Path, data: bytes) -> None:
    """Publish an already-finished archive atomically, never overwriting files.

    Requires hardlink support on the output filesystem (normal for Fedora).
    Temporary data is stored in the same directory as the final ZIP, so a
    failure leaves no partially written final archive for another reader.
    """
    if len(data) > MAX_ZIP_BYTES:
        raise ValueError("Generated ZIP exceeds size limit")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".ser-proof-", suffix=".tmp",
            dir=output_path.parent, delete=False,
        ) as temporary:
            temp_path = Path(temporary.name)
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())
        # os.link fails with FileExistsError if the final path already exists,
        # including when it is a symlink. The final name appears in one step.
        os.link(temp_path, output_path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _readme() -> bytes:
    return (
        "REMEDITRACE - LOCAL PROOF PACKAGE\n"
        "================================================\n\n"
        "Contents: original BEFORE/AFTER assessment JSON bytes, optional\n"
        "original .sha256 sidecars, comparison JSON, comparison PDF,\n"
        "and a manifest listing the SHA-256 of each packaged file.\n\n"
        "The manifest allows checks for accidental changes and inconsistencies.\n"
        "Neither these hashes nor this ZIP prove authorship, origin, timing,\n"
        "security compliance, successful remediation, or authenticity.\n"
        "Anyone who can replace the whole package can generate new hashes.\n"
        "Legacy files without fingerprints are explicitly marked as such.\n"
        "No automatic remediation or system changes occur during packaging.\n\n"
        "Verify with:\n"
        "  python -m security_evidence_reporter.proof_bundle verify PATH.zip\n"
    ).encode("utf-8")


def create_proof_bundle(before_path: Path, after_path: Path, output_path: Path, *,
                        expected_snapshots=None) -> Path:
    """Validate inputs, preserve their bytes and create an exclusive ZIP output."""
    before_path, after_path, output_path = map(Path, (before_path, after_path, output_path))
    if before_path.resolve() == after_path.resolve():
        raise ValueError("Choose two different saved assessments")
    if output_path.suffix.lower() != ".zip":
        raise ValueError("Proof package output must end in .zip")

    old_bytes, before, old_sidecar, old_status = _source_snapshot(before_path)
    new_bytes, after, new_sidecar, new_status = _source_snapshot(after_path)
    if expected_snapshots is not None and expected_snapshots != (
            (old_bytes, old_sidecar), (new_bytes, new_sidecar)):
        raise ValueError("Selected evidence changed. Compare the pair again.")
    summary = build_comparison_summary(before, after)

    payloads = {
        "assessments/before.json": old_bytes,
        "assessments/after.json": new_bytes,
        "comparison/comparison.json": _encode_json(summary),
        "README.txt": _readme(),
    }
    if old_sidecar is not None:
        payloads["assessments/before.json.sha256"] = old_sidecar
    if new_sidecar is not None:
        payloads["assessments/after.json.sha256"] = new_sidecar

    with tempfile.TemporaryDirectory(prefix="ser-proof-report-") as folder:
        report = Path(folder) / "comparison.pdf"
        generate_comparison_pdf(before, after, report, source_snapshots=(
            VerifiedAssessment(before, old_bytes, old_sidecar, old_status),
            VerifiedAssessment(after, new_bytes, new_sidecar, new_status),
        ))
        payloads["reports/comparison.pdf"] = _read_bounded(report, MAX_PACKAGE_FILE)

    manifest = {
        "format": FORMAT,
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "before_assessment_id": before["assessment_id"],
        "after_assessment_id": after["assessment_id"],
        "source_fingerprints": {"before": old_status, "after": new_status},
        "files": {
            name: {"sha256": _sha256(data), "size_bytes": len(data)}
            for name, data in sorted(payloads.items())
        },
        "limitations": (
            "This package is self-consistent evidence, not a digital signature or "
            "trusted timestamp. A matching hash does not authenticate the scanner "
            "or prove the security condition was fixed. Legacy files without "
            "fingerprints have no pre-existing integrity baseline."
        ),
    }
    payloads["manifest.json"] = _encode_json(manifest)

    if len(payloads) > MAX_ZIP_ENTRIES:
        raise ValueError("Too many entries in ZIP")
    if sum(map(len, payloads.values())) > MAX_PACKAGE_TOTAL:
        raise ValueError("Package expands beyond size limit")
    for name, data in payloads.items():
        if len(data) > _allowed_entry_limit(name):
            raise ValueError(f"ZIP member exceeds size limit: {name}")

    # Build in memory first so failures cannot leave an unfinished output file.
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, data in sorted(payloads.items()):
            archive.writestr(name, data)
    data = memory.getvalue()
    _verify_proof_bytes(data)
    _publish_zip_exclusively(output_path, data)
    return output_path


def verify_proof_bundle(bundle_path: Path) -> dict:
    """Check package membership, bytes, schema, comparison and sidecar consistency.

    IMPORTANT: A consistent package may still be entirely fabricated/replaced.
    """
    try:
        data = read_regular_bytes(Path(bundle_path), MAX_ZIP_BYTES)
    except ValueError as exc:
        raise ValueError("ZIP exceeds size limit") from exc
    except OSError as exc:
        raise ValueError(f"Cannot read ZIP: {exc}") from exc
    return _verify_proof_bytes(data)


def _verify_proof_bytes(data: bytes) -> dict:
    if len(data) > MAX_ZIP_BYTES:
        raise ValueError("ZIP exceeds size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            infos = archive.infolist()
            names = [entry.filename for entry in infos]
            if len(names) != len(set(names)):
                raise ValueError("Duplicate filenames in ZIP")
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ValueError("Too many entries in ZIP")
            if "manifest.json" not in names:
                raise ValueError("Missing manifest.json")
            if not FIXED_FILES.issubset(set(names)):
                raise ValueError("Missing required package file")
            if sum(entry.file_size for entry in infos) > MAX_PACKAGE_TOTAL:
                raise ValueError("Package expands beyond size limit")
            payloads = {}
            for info in infos:
                _safe_zip_member(info)
                # A bounded stream read ensures a corrupt size field cannot
                # cause unbounded allocation, even before hash validation.
                with archive.open(info, "r") as member:
                    content = member.read(_allowed_entry_limit(info.filename) + 1)
                    if len(content) > _allowed_entry_limit(info.filename):
                        raise ValueError(f"ZIP member exceeds size limit: {info.filename}")
                    if member.read(1):
                        raise ValueError(f"ZIP member exceeds stated size: {info.filename}")
                if len(content) != info.file_size:
                    raise ValueError(f"ZIP member size mismatch: {info.filename}")
                payloads[info.filename] = content
    except (zipfile.BadZipFile, RuntimeError, EOFError, OSError,
            NotImplementedError, zlib.error) as exc:
        raise ValueError(f"Cannot read ZIP: {exc}") from exc

    try:
        manifest = decode_strict_json(payloads["manifest.json"])
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise ValueError("Unsupported package format")
        file_table = manifest["files"]
        if not isinstance(file_table, dict) or set(file_table) != set(payloads) - {"manifest.json"}:
            raise ValueError("Manifest file inventory does not match package")
        if not FIXED_FILES.issubset(payloads):
            raise ValueError("Missing required package file")
        for name, attributes in file_table.items():
            if (not isinstance(attributes, dict) or type(attributes.get("size_bytes")) is not int
                    or attributes["size_bytes"] != len(payloads[name])):
                raise ValueError(f"File size mismatch: {name}")
            if attributes.get("sha256") != _sha256(payloads[name]):
                raise ValueError(f"File SHA-256 mismatch: {name}")

        fingerprints = {}
        for role in ("before", "after"):
            source_name = f"assessments/{role}.json"
            sidecar_name = source_name + ".sha256"
            if sidecar_name in payloads:
                digest = payloads[sidecar_name]
                if DIGEST_PATTERN.fullmatch(digest) is None or digest.decode("ascii").strip() != _sha256(payloads[source_name]):
                    raise ValueError(f"Sidecar fingerprint mismatch: {role}")
                fingerprints[role] = "match"
            else:
                fingerprints[role] = "missing"
        if manifest.get("source_fingerprints") != fingerprints:
            raise ValueError("Manifest fingerprint state differs from packaged files")
        before = decode_assessment_json(payloads["assessments/before.json"])
        after = decode_assessment_json(payloads["assessments/after.json"])
        summary = build_comparison_summary(before, after)
        stored_summary = decode_strict_json(payloads["comparison/comparison.json"])
        # Compare canonical JSON rather than Python equality,
        # which conflates booleans, integers and floats.
        if _encode_json(stored_summary) != _encode_json(summary):
            raise ValueError("Stored comparison does not match packaged assessments")
        report = payloads["reports/comparison.pdf"]
        if not report.startswith(b"%PDF-") or b"%%EOF" not in report[-1024:]:
            raise ValueError("Comparison PDF is missing a required header or EOF marker")
        if manifest.get("before_assessment_id") != before["assessment_id"] or manifest.get("after_assessment_id") != after["assessment_id"]:
            raise ValueError("Manifest assessment IDs are inconsistent")
    except (KeyError, TypeError, UnicodeError, OverflowError) as exc:
        raise ValueError(f"Invalid package structure: {exc}") from exc

    return {
        "status": "internally_consistent",
        "fingerprints": fingerprints,
        "counts": summary["counts"],
        "files_checked": len(file_table),
        "note": "Local consistency only; not proof of origin, authenticity or remediation.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect local proof ZIP consistency")
    commands = parser.add_subparsers(dest="action", required=True)
    command = commands.add_parser("verify", help="Check ZIP content against its manifest")
    command.add_argument("package", type=Path)
    args = parser.parse_args()
    try:
        result = verify_proof_bundle(args.package)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Package verification FAILED: {exc}\n")
    print("Package consistency: PASSED (not authenticated)")
    print(f"Files checked: {result['files_checked']}")
    print(f"Original fingerprints: {result['fingerprints']}")
    print(result["note"])


if __name__ == "__main__":
    main()
