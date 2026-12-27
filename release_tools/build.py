"""Build a source ZIP from a pinned committed Git tree, not working files."""

from __future__ import annotations

import argparse
import hashlib
import os
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ARCHIVE_TOP = "RemediTrace-Linux-v0.2-dev"
ARCHIVE_NAME = f"{ARCHIVE_TOP}-source.zip"
FIXED_DATE = (2026, 1, 1, 0, 0, 0)
STATIC_FILES = {
    "release_tools/__init__.py": "release_tools/__init__.py",
    "release_tools/desktop.py": "release_tools/desktop.py",
    "release_tools/install.py": "install.py",
    "release_tools/requirements-linux.txt": "requirements-linux.txt",
    "release_tools/RELEASE-README.txt": "README.txt",
    "release_tools/THIRD-PARTY-NOTICES.txt": "THIRD-PARTY-NOTICES.txt",
    "assets/ser-icon.svg": "assets/ser-icon.svg",
}


def source_files(project_root: Path) -> dict[str, Path]:
    """Inspect a working-tree inventory for development only; not used by builds."""
    root = Path(project_root).resolve(strict=True)
    pkg = root / "security_evidence_reporter"
    if not (pkg / "gui.py").is_file() or not (pkg / "__init__.py").is_file():
        raise FileNotFoundError("This must run in a complete SER project with gui.py and __init__.py")
    if not (root / "examples" / "before.json").is_file() or not (root / "examples" / "after.json").is_file():
        raise FileNotFoundError("Missing required examples/before.json or examples/after.json")
    files = {}
    for p in sorted(pkg.rglob("*.py")):
        # Never ship symlinks, even when they point inside the project.
        if p.is_symlink() or any(parent.is_symlink() for parent in p.parents if parent != root):
            raise ValueError(f"Refusing to include symlink in release: {p}")
        files[p.relative_to(root).as_posix()] = p
    for name in ("before.json", "after.json"):
        files[f"examples/{name}"] = root / "examples" / name
    for source, destination in STATIC_FILES.items():
        if not (root / source).is_file():
            raise FileNotFoundError(f"Missing release asset: {source}")
        files[destination] = root / source
    # Include the project license and notices in source archives when present.
    for name in ("LICENSE", "NOTICE"):
        path = root / name
        if path.exists() or path.is_symlink():
            files[name] = path
    # New RemediTrace icons are optional for legacy fixture compatibility,
    # and included in real releases whenever present.
    for icon_name in ("remeditrace-icon.png", "remeditrace-icon-128.png",
                      "remeditrace-icon-64.png", "remeditrace-mark.png"):
        icon_path = root / "assets" / icon_name
        if icon_path.is_file():
            files[f"assets/{icon_name}"] = icon_path
    for name, p in files.items():
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root):
            raise ValueError(f"Unsafe source entry: {name}")
    return files


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=30).stdout


def committed_sources(root):
    """Return allowed regular blobs from exactly one committed revision."""
    top = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel").rstrip(b"\n")))
    if top.resolve() != root:
        raise ValueError("Build from the root of the RemediTrace Git checkout")
    revision = _git(root, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    entries = _git(root, "ls-tree", "-r", "-z", revision)
    required = dict(STATIC_FILES)
    required.update({f"examples/{name}": f"examples/{name}"
                     for name in ("before.json", "after.json")})
    optional = {f"assets/{name}": f"assets/{name}" for name in (
        "remeditrace-icon.png", "remeditrace-icon-128.png",
        "remeditrace-icon-64.png", "remeditrace-mark.png")}
    optional.update({name: name for name in ("LICENSE", "NOTICE")})
    found = set()
    result = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        path = os.fsdecode(raw_path)
        if path.startswith("security_evidence_reporter/") and path.endswith(".py"):
            dest = path
        else:
            dest = required.get(path, optional.get(path))
        if dest is None:
            continue
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise ValueError(f"Unsafe committed release entry: {path}")
        found.add(path)
        result[dest] = _git(root, "cat-file", "blob", oid)
    needed = set(required) | {"security_evidence_reporter/gui.py",
                              "security_evidence_reporter/__init__.py"}
    if not needed.issubset(found):
        raise ValueError("Committed release source is incomplete")
    manifest = {"format": "remeditrace-source-release-v1", "source_commit": revision,
                "files": {name: hashlib.sha256(data).hexdigest()
                          for name, data in sorted(result.items())}}
    result["release-manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    return result


def build_release(project_root: Path, destination: Path | None = None) -> tuple[Path, str]:
    root = Path(project_root).resolve(strict=True)
    content = committed_sources(root)
    output = Path(destination) if destination else root / "dist" / ARCHIVE_NAME
    output = output.expanduser().absolute()
    if output.suffix.lower() != ".zip":
        raise ValueError("Release output must end in .zip")
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".ser-release-",
                                         suffix=".zip.tmp", delete=False) as f:
            temp = Path(f.name)
        with zipfile.ZipFile(temp, "w", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=9, allowZip64=False) as archive:
            for arcname, source in sorted(content.items()):
                info = zipfile.ZipInfo(f"{ARCHIVE_TOP}/{arcname}", date_time=FIXED_DATE)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100644 << 16)
                archive.writestr(info, source, compress_type=zipfile.ZIP_DEFLATED)
        os.link(temp, output, follow_symlinks=False)
    finally:
        if temp and temp.exists():
            temp.unlink()
    sha256 = hashlib.sha256(output.read_bytes()).hexdigest()
    return output, sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a privacy-safe Linux source release")
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        path, digest = build_release(args.project, args.output)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        return 1
    print(f"Linux source release created: {path}")
    print(f"SHA-256: {digest}")
    print("Only application source, example data, installer, and logo are included.")
    print("No assessments, reports, existing virtualenv, or private scan history are included.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
