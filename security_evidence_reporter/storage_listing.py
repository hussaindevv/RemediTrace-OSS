"""Stable listing of JSON evidence from XDG and optional legacy folders."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

def assessment_paths(directories: Path | Iterable[Path]) -> list[Path]:
    if isinstance(directories, (str, Path)):
        folders = (Path(directories),)
    else:
        folders = tuple(Path(item) for item in directories)
    paths = []
    seen_paths = set()
    for folder in folders:
        if folder.is_symlink() or not folder.is_dir():
            continue
        for path in folder.glob("assessment-*.json"):
            if path not in seen_paths:
                seen_paths.add(path)
                paths.append(path)
    # Filenames sort by scan timestamp, irrespective of storage location.
    # XDG is listed first for equal filenames (stable sort).
    return sorted(paths, key=lambda p: p.name, reverse=True)
