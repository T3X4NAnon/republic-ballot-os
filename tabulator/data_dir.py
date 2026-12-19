"""Resolve the optional Election Day writable data directory.

The live OS boot media stays read-only. Per-ballot signed running snapshots
and the closing bundle are written only when ``RBO_DATA_DIR`` is configured
or a writable volume labeled ``RBO_DATA`` is mounted at ``/mnt/rbo-data``.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_MOUNT = Path("/mnt/rbo-data")
MOUNT_STAMP = ".rbo_data"


def resolve_data_dir(explicit: str | Path | None = None) -> Path | None:
    """Return a writable data directory, or None when durable saves are disabled."""
    if explicit is not None:
        path = Path(explicit)
        path.mkdir(parents=True, exist_ok=True)
        return path

    env = os.environ.get("RBO_DATA_DIR", "").strip()
    if env:
        path = Path(env)
        if path == DEFAULT_MOUNT and not _data_volume_ready(path):
            return None
        path.mkdir(parents=True, exist_ok=True)
        if not os.access(path, os.W_OK):
            raise RuntimeError(f"RBO_DATA_DIR is not writable: {path}")
        return path

    if _data_volume_ready(DEFAULT_MOUNT):
        return DEFAULT_MOUNT
    return None


def next_part_dir(root: Path) -> Path:
    """Allocate the next ``part_XX`` directory for this boot's session."""
    highest = 0
    if root.exists():
        for entry in root.iterdir():
            if not entry.is_dir() or not entry.name.startswith("part_"):
                continue
            suffix = entry.name.split("_", 1)[1]
            if suffix.isdigit():
                highest = max(highest, int(suffix))
    part = root / f"part_{highest + 1:02d}"
    part.mkdir(parents=True, exist_ok=True)
    return part


def _data_volume_ready(path: Path) -> bool:
    if not path.is_dir() or not os.access(path, os.W_OK):
        return False
    if (path / MOUNT_STAMP).exists():
        return True
    try:
        return path.is_mount()
    except OSError:
        return False
