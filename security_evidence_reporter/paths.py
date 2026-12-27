"""XDG-aware local evidence paths; lookup never creates or migrates files.

Default Linux location: ~/.local/share/remeditrace/{assessments,reports}.
XDG_DATA_HOME is honored only when absolute, per the XDG specification.
A new location does not make old project-root evidence disappear: the GUI
lists both the new location and the legacy project folder read-only.
"""

from __future__ import annotations

import os
from pathlib import Path

APP_DIR = "remeditrace"
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def data_directory() -> Path:
    override = os.environ.get("XDG_DATA_HOME", "")
    home = Path(override).expanduser() if override else Path.home() / ".local" / "share"
    if not home.is_absolute():
        home = Path.home() / ".local" / "share"
    return home / APP_DIR


def assessments_directory(*, create: bool = False) -> Path:
    directory = data_directory() / "assessments"
    if create:
        ensure_private_directory(directory)
    return directory


def reports_directory(*, create: bool = False) -> Path:
    directory = data_directory() / "reports"
    if create:
        ensure_private_directory(directory)
    return directory


def legacy_assessments_directory(project_root: Path | None = None) -> Path:
    return (Path(project_root) if project_root is not None else PROJECT_ROOT) / "assessments"


def readable_assessment_directories(project_root: Path | None = None) -> tuple[Path, ...]:
    """Prefer new storage; also show unmodified legacy assessments."""
    modern = assessments_directory()
    old = legacy_assessments_directory(project_root)
    if modern.absolute() == old.absolute():
        return (modern,)
    return (modern, old)


def ensure_private_directory(directory: Path) -> Path:
    """Create only the application's own XDG root/descendant with 0700.

    Never follow a symlink at the app-root or requested final directory.
    Parent XDG directories are owned by the OS/user and are not chmod'd.
    """
    directory = Path(directory)
    app_root = data_directory()
    if directory != app_root and app_root not in directory.parents:
        raise ValueError("Expected a directory inside RemediTrace's user-data folder")
    for folder in (app_root, directory):
        if folder.is_symlink():
            raise OSError(f"Refusing symlink data directory: {folder}")
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if folder.is_symlink() or not folder.is_dir():
            raise OSError(f"Invalid data directory: {folder}")
        folder.chmod(0o700)
    return directory
