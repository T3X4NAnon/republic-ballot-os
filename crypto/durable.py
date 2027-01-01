"""fsync-flushed writes for Election Day RBO_DATA records."""

from __future__ import annotations

import os
from pathlib import Path


def write_fsync(
    path: str | Path,
    text: str,
    *,
    encoding: str = "utf-8",
    mode: int | None = None,
) -> Path:
    """Write ``text`` to ``path``, fsync the file, then fsync the directory.

    The sequence is ``tmp`` -> ``flush`` -> ``fsync`` -> ``os.replace`` ->
    directory ``fsync``, so a crash leaves either the previous complete file
    or the new complete file.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    create_mode = 0o600 if mode is not None else 0o644
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, create_mode)
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    os.replace(tmp, target)
    _fsync_directory(target.parent)
    return target


def unlink_fsync(path: str | Path) -> None:
    """Remove ``path`` if it exists and fsync the parent directory."""
    target = Path(path)
    try:
        target.unlink()
    except FileNotFoundError:
        return
    _fsync_directory(target.parent)


def _fsync_directory(directory: Path) -> None:
    dir_fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
