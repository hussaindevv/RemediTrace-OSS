"""One-time installer for a shareable Linux source release.

Run from an EXTRACTED release folder with `python3 install.py`.
The folder remains the app location; new assessments use XDG user data.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from release_tools.desktop import install_desktop, uninstall_desktop


def install(root: Path, *, skip_deps: bool = False) -> Path:
    root = Path(root).resolve()
    if sys.version_info < (3, 10):
        raise RuntimeError("Python 3.10+ is required")
    if not sys.platform.startswith("linux"):
        raise RuntimeError("This installer supports Linux only")
    requirements = root / "requirements-linux.txt"
    if not requirements.is_file():
        raise FileNotFoundError("requirements-linux.txt not found. Extract the entire release first.")
    python = root / ".venv" / "bin" / "python"
    if not python.is_file():
        subprocess.run([sys.executable, "-m", "venv", str(root / ".venv")], check=True)
    if not skip_deps:
        print("Installing GUI, PDF and signing dependencies into the local virtualenv...")
        subprocess.run([str(python), "-m", "pip", "install", "-r", str(requirements)], check=True)
    print("Checking installed Python imports...")
    subprocess.run([str(python), "-c", "import PySide6, reportlab; import security_evidence_reporter.gui; from security_evidence_reporter.collector_identity import initialize_identity; from security_evidence_reporter.collector_signing import verify_evidence"],
                   cwd=root, check=True)
    return install_desktop(root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install RemediTrace MVP from an extracted Linux source release")
    parser.add_argument("--uninstall-launcher", action="store_true", help="Remove only the menu entry; keep all data")
    parser.add_argument("--skip-deps", action="store_true", help="Do not run pip (use only if dependencies installed)")
    args = parser.parse_args(argv)
    try:
        if args.uninstall_launcher:
            print("Launcher removed." if uninstall_desktop() else "Launcher was not installed.")
            print("This does not delete the application folder or assessments.")
        else:
            target = install(Path(__file__).resolve().parent, skip_deps=args.skip_deps)
            print(f"Desktop launcher installed at: {target}")
            print("Open 'RemediTrace' from the application menu.")
            print("Do not move the extracted release folder without reinstalling its launcher.")
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Installation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
