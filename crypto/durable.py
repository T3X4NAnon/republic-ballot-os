"""fsync-flushed writes for Election Day RBO_DATA records."""

from __future__ import annotations

import os
import stat
from pathlib import Path


class UnsafeFileError(ValueError):
    """Raised when a custody or clock-seal path is a symlink or has unsafe permissions."""


def read_secure_regular_file(path: str | Path, *, secret: bool = True) -> bytes:
    """Read a regular file after rejecting symlinks and unsafe permissions."""
    target = Path(path)
    try:
        info = os.lstat(target)
    except OSError as exc:
        raise UnsafeFileError(f"could not inspect {target.name}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise UnsafeFileError(f"refusing symlink {target.name}")
    if not stat.S_ISREG(info.st_mode):
        raise UnsafeFileError(f"{target.name} is not a regular file")
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o022:
        raise UnsafeFileError(f"{target.name} is group- or world-writable")
    if secret and (mode & 0o077):
        raise UnsafeFileError(f"{target.name} must be mode 0o600")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target), flags)
    try:
        opened = os.fstat(fd)
        if stat.S_ISLNK(opened.st_mode) or not stat.S_ISREG(opened.st_mode):
            raise UnsafeFileError(f"{target.name} changed during open")
        chunks = []
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.append(block)
        return b"".join(chunks)
    finally:
        os.close(fd)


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
