"""Safely register the existing RemediTrace project in Linux menus.

No sudo, pip calls, or system-level changes. This is a desktop launcher,
not a self-contained executable. Project files must remain in their location.
"""

from __future__ import annotations

import argparse
import os
import sys
import subprocess
import tempfile
from pathlib import Path

APP_ID = "security-evidence-reporter-proof"
DESKTOP_FILENAME = f"{APP_ID}.desktop"
MANAGED_MARKER = "X-SER-Managed=true"


def _data_home() -> Path:
    configured = os.environ.get("XDG_DATA_HOME", "")
    home = Path(configured).expanduser() if configured else Path.home() / ".local" / "share"
    return home if home.is_absolute() else Path.home() / ".local" / "share"


def _escape_desktop_string(text: str) -> str:
    """Escape simple Desktop Entry string values (not Exec command words)."""
    if "\n" in text or "\r" in text or "\0" in text:
        raise ValueError("Desktop entry paths cannot include control characters")
    return text.replace("\\", "\\\\")


def quote_exec_word(value: str) -> str:
    """Quote one executable argument for the freedesktop Desktop Entry Exec key."""
    if any(c in value for c in ("\r", "\n", "\0")):
        raise ValueError("Exec arguments cannot contain control characters")
    # Desktop entries parse backslash escaping, then Exec command quoting.
    # Encode a backslash as four literal backslashes in the final .desktop file.
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("`", "\\`")
        .replace("$", "\\$")
    )
    escaped = escaped.replace("\\", "\\\\").replace("%", "%%")
    return f'"{escaped}"'


def validate_project(project_root: Path) -> Path:
    project_root = Path(project_root).expanduser().resolve(strict=True)
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Desktop launcher installation is supported on Linux only")
    if not (project_root / "security_evidence_reporter" / "gui.py").is_file():
        raise FileNotFoundError("Missing security_evidence_reporter/gui.py")
    python = project_root / ".venv" / "bin" / "python"
    if not python.is_file() or not os.access(python, os.X_OK):
        raise FileNotFoundError(
            "Missing project virtualenv interpreter. Activate or create .venv first."
        )
    return project_root


def check_runtime(project_root: Path) -> Path:
    """Import the Qt GUI and PDF engine using the actual project venv."""
    root = validate_project(project_root)
    python = root / ".venv" / "bin" / "python"
    result = subprocess.run(
        [str(python), "-c", "import PySide6, reportlab, security_evidence_reporter.gui"],
        cwd=root, capture_output=True, text=True, timeout=30, check=False,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"The project venv cannot import the GUI: {detail[:800]}")
    return root


def make_desktop_entry(project_root: Path) -> str:
    project_root = validate_project(project_root)
    python = project_root / ".venv" / "bin" / "python"
    # New installations use the approved RemediTrace PNG; keep legacy SVG fallback
    # for source compatibility and existing packaging tests.
    icon = project_root / "assets" / "remeditrace-icon.png"
    if not icon.is_file():
        icon = project_root / "assets" / "ser-icon.svg"
    if not icon.is_file():
        raise FileNotFoundError("Missing RemediTrace application icon")
    return ("[Desktop Entry]\n"
            "Type=Application\n"
            "Version=1.0\n"
            "Name=RemediTrace\n"
            "GenericName=Offline security evidence and verification\n"
            "Comment=Evidence, not assumptions. Scan, compare, verify and report.\n"
            f"Exec={quote_exec_word(str(python))} -m security_evidence_reporter.gui\n"
            f"TryExec={_escape_desktop_string(str(python))}\n"
            f"Path={_escape_desktop_string(str(project_root))}\n"
            f"Icon={_escape_desktop_string(str(icon))}\n"
            "Terminal=false\n"
            "Categories=Utility;System;\n"
            "StartupNotify=true\n"
            f"{MANAGED_MARKER}\n")


def desktop_path(data_home: Path | None = None) -> Path:
    return (Path(data_home) if data_home is not None else _data_home()) / "applications" / DESKTOP_FILENAME


def install_desktop(project_root: Path, data_home: Path | None = None) -> Path:
    entry = make_desktop_entry(project_root)
    target = desktop_path(data_home)
    if target.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlink: {target}")
    if target.exists() and MANAGED_MARKER not in target.read_text(encoding="utf-8"):
        raise RuntimeError(f"Refusing to overwrite an unrecognized launcher: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tempname = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent,
                                         prefix=".ser-desktop-", suffix=".tmp", delete=False) as file:
            tempname = Path(file.name)
            file.write(entry)
        tempname.chmod(0o755)
        os.replace(tempname, target)
    finally:
        if tempname and tempname.exists():
            tempname.unlink()
    return target


def uninstall_desktop(data_home: Path | None = None) -> bool:
    target = desktop_path(data_home)
    if not target.exists() and not target.is_symlink():
        return False
    if target.is_symlink():
        raise RuntimeError(f"Refusing to remove symlink: {target}")
    if MANAGED_MARKER not in target.read_text(encoding="utf-8"):
        raise RuntimeError(f"Refusing to remove unrecognized launcher: {target}")
    target.unlink()
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install a safe Fedora/KDE application-menu launcher")
    parser.add_argument("action", choices=["install", "remove", "check"])
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    try:
        if args.action == "install":
            check_runtime(args.project)
            path = install_desktop(args.project)
            print(f"Installed desktop launcher: {path}")
            print("Search for 'RemediTrace' in the Fedora application menu.")
            print("Keep the project folder in its current location or reinstall the launcher after moving it.")
        elif args.action == "remove":
            removed = uninstall_desktop()
            print("Launcher removed." if removed else "No installed launcher found.")
            print("Project files, JSON assessments, and reports were not deleted.")
        else:
            root = check_runtime(args.project)
            print("Project virtualenv and GUI/PDF imports: OK")
            print(f"Expected launcher: {desktop_path()}")
            print(f"Project folder: {root}")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
