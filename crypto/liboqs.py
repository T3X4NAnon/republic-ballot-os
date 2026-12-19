"""Minimal ctypes binding to liboqs ML-DSA-65.

This module loads a locally installed ``liboqs`` shared library and calls
``OQS_SIG_alg_ml_dsa_65``. It performs no network access. Auditors can read
the entire native binding in this file.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from pathlib import Path

ALGORITHM = b"ML-DSA-65"
PUBLIC_KEY_BYTES = 1952
SECRET_KEY_BYTES = 4032
SIGNATURE_BYTES = 3309
OQS_SUCCESS = 0

_LIB: ctypes.CDLL | None = None
_SIG: int | None = None

# Production loads liboqs only from these root-owned system library directories.
TRUSTED_LIB_DIRS = (
    Path("/usr/local/lib"),
    Path("/usr/lib"),
    Path("/usr/lib/x86_64-linux-gnu"),
    Path("/lib/x86_64-linux-gnu"),
    Path("/usr/local/lib/x86_64-linux-gnu"),
)
_DEV_PATH_OPT_IN = {"1", "true", "yes"}


class LiboqsError(RuntimeError):
    """Raised when liboqs is missing or an ML-DSA-65 operation fails."""


def library_path() -> str:
    """Return the filesystem path of the loaded liboqs shared library."""
    return _load().path


def keypair() -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 keypair as raw FIPS 204 byte strings."""
    lib, sig = _handle()
    public_key = ctypes.create_string_buffer(PUBLIC_KEY_BYTES)
    secret_key = ctypes.create_string_buffer(SECRET_KEY_BYTES)
    status = lib.OQS_SIG_keypair(sig, public_key, secret_key)
    if status != OQS_SUCCESS:
        _cleanse(lib, secret_key)
        raise LiboqsError("liboqs ML-DSA-65 key generation failed")
    public_bytes = public_key.raw[:PUBLIC_KEY_BYTES]
    secret_bytes = secret_key.raw[:SECRET_KEY_BYTES]
    _cleanse(lib, secret_key)
    return public_bytes, secret_bytes


def sign(secret_key: bytes, message: bytes, context: bytes) -> bytes:
    """Sign ``message`` with ML-DSA-65 and a FIPS 204 context string."""
    lib, sig = _handle()
    signature = ctypes.create_string_buffer(SIGNATURE_BYTES)
    signature_len = ctypes.c_size_t(0)
    secret_buf = ctypes.create_string_buffer(secret_key, SECRET_KEY_BYTES)
    status = lib.OQS_SIG_sign_with_ctx_str(
        sig,
        signature,
        ctypes.byref(signature_len),
        message,
        len(message),
        context,
        len(context),
        secret_buf,
    )
    _cleanse(lib, secret_buf)
    if status != OQS_SUCCESS or signature_len.value != SIGNATURE_BYTES:
        raise LiboqsError("liboqs ML-DSA-65 signing failed")
    return signature.raw[:SIGNATURE_BYTES]


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    """Return True only when liboqs accepts the ML-DSA-65 signature."""
    lib, sig = _handle()
    status = lib.OQS_SIG_verify_with_ctx_str(
        sig,
        message,
        len(message),
        signature,
        len(signature),
        context,
        len(context),
        public_key,
    )
    return status == OQS_SUCCESS


def _handle() -> tuple[ctypes.CDLL, int]:
    lib = _load()
    global _SIG
    if _SIG is None:
        if not lib.OQS_SIG_alg_is_enabled(ALGORITHM):
            raise LiboqsError("liboqs was built without ML-DSA-65")
        if not lib.OQS_SIG_supports_ctx_str(ALGORITHM):
            raise LiboqsError("liboqs ML-DSA-65 does not support FIPS 204 context strings")
        sig = lib.OQS_SIG_new(ALGORITHM)
        if not sig:
            raise LiboqsError("liboqs could not construct an ML-DSA-65 signer")
        _SIG = sig
    return lib, _SIG


def _load() -> ctypes.CDLL:
    global _LIB
    if _LIB is not None:
        return _LIB
    path = _find_library()
    lib = ctypes.CDLL(path)
    lib.path = path
    _bind(lib)
    lib.OQS_init()
    _LIB = lib
    return lib


def _dev_path_allowed() -> bool:
    return os.environ.get("RBO_LIBOQS_ALLOW_DEV_PATH", "").strip().lower() in _DEV_PATH_OPT_IN


def _canonical_library(path: Path) -> Path | None:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file():
        return None
    return resolved


def _is_trusted_library(resolved: Path) -> bool:
    for directory in TRUSTED_LIB_DIRS:
        try:
            resolved.relative_to(directory.resolve())
            return True
        except (OSError, ValueError):
            continue
    return False


def _accept_library(candidate: str, *, allow_untrusted: bool) -> str | None:
    if not candidate:
        return None
    path = Path(candidate)
    if not path.is_absolute():
        # ctypes.util.find_library() may return a bare SONAME such as
        # liboqs.so.10. Resolve that name only inside trusted directories.
        for directory in TRUSTED_LIB_DIRS:
            accepted = _accept_library(str(directory / candidate), allow_untrusted=False)
            if accepted:
                return accepted
        return None
    resolved = _canonical_library(path)
    if resolved is None:
        return None
    if _is_trusted_library(resolved) or allow_untrusted:
        return str(resolved)
    return None


def _find_library() -> str:
    override = os.environ.get("RBO_LIBOQS_PATH", "").strip()
    if override:
        accepted = _accept_library(override, allow_untrusted=_dev_path_allowed())
        if accepted:
            return accepted
        raise LiboqsError(
            "RBO_LIBOQS_PATH must name a liboqs shared library under a trusted "
            "system library directory, or RBO_LIBOQS_ALLOW_DEV_PATH=1 must be "
            "set for an explicit development/test override"
        )

    candidates: list[str] = []
    found = ctypes.util.find_library("oqs")
    if found:
        candidates.append(found)
    candidates.extend(
        [
            "/usr/local/lib/liboqs.so",
            "/usr/lib/liboqs.so",
            "/usr/lib/x86_64-linux-gnu/liboqs.so",
            "/lib/x86_64-linux-gnu/liboqs.so",
        ]
    )
    for candidate in candidates:
        accepted = _accept_library(candidate, allow_untrusted=False)
        if accepted:
            return accepted
    raise LiboqsError(
        "liboqs shared library not found; install the pinned liboqs runtime "
        "or set RBO_LIBOQS_PATH"
    )


def _bind(lib: ctypes.CDLL) -> None:
    lib.OQS_init.restype = None
    lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
    lib.OQS_SIG_supports_ctx_str.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_supports_ctx_str.restype = ctypes.c_bool
    lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_new.restype = ctypes.c_void_p
    lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
    lib.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.OQS_SIG_keypair.restype = ctypes.c_int
    lib.OQS_SIG_sign_with_ctx_str.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.OQS_SIG_sign_with_ctx_str.restype = ctypes.c_int
    lib.OQS_SIG_verify_with_ctx_str.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.OQS_SIG_verify_with_ctx_str.restype = ctypes.c_int
    lib.OQS_MEM_cleanse.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


def _cleanse(lib: ctypes.CDLL, buf: ctypes.Array) -> None:
    lib.OQS_MEM_cleanse(buf, ctypes.sizeof(buf))
