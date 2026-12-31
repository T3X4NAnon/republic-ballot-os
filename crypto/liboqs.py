"""Minimal ctypes binding to liboqs ML-DSA-87 (CNSA 2.0) and legacy ML-DSA-65.

This module loads a locally installed ``liboqs`` shared library and calls
``OQS_SIG_alg_ml_dsa_87`` by default (NSA CNSA 2.0 / NIST FIPS 204 Level 5),
while retaining ``OQS_SIG_alg_ml_dsa_65`` for backward-compatible verification
of v0.1.0-v0.1.4 bundles. It performs no network access. Auditors can read the
entire native binding in this file.
"""

from __future__ import annotations

import atexit
import ctypes
import ctypes.util
import os
from pathlib import Path

ALGORITHM = b"ML-DSA-87"
LEGACY_ALGORITHM = b"ML-DSA-65"

# (public_key_bytes, secret_key_bytes, signature_bytes) per NIST FIPS 204.
ALGORITHM_SPECS: dict[bytes, tuple[int, int, int]] = {
    b"ML-DSA-87": (2592, 4896, 4627),
    b"ML-DSA-65": (1952, 4032, 3309),
}

PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES = ALGORITHM_SPECS[ALGORITHM]
OQS_SUCCESS = 0

_LIB: ctypes.CDLL | None = None
_SIGS: dict[bytes, int] = {}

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
    """Raised when liboqs is missing or an ML-DSA operation fails."""


def library_path() -> str:
    """Return the filesystem path of the loaded liboqs shared library."""
    return _load().path


def _spec_for(algorithm: bytes) -> tuple[int, int, int]:
    spec = ALGORITHM_SPECS.get(algorithm)
    if spec is None:
        raise LiboqsError(f"unsupported liboqs signature algorithm: {algorithm!r}")
    return spec


def _binary(data: bytes | bytearray):
    # Pass binary data to liboqs without copying mutable secret buffers.
    if isinstance(data, bytearray):
        if not data:
            return b""
        return (ctypes.c_char * len(data)).from_buffer(data)
    return data


def wipe(buffer: bytearray) -> None:
    # Overwrite a mutable secret-key buffer in place.
    if not isinstance(buffer, bytearray):
        raise TypeError("only mutable bytearray buffers can be wiped")
    if not buffer:
        return
    view = (ctypes.c_char * len(buffer)).from_buffer(buffer)
    try:
        lib = _LIB
        if lib is not None:
            try:
                lib.OQS_MEM_cleanse(view, len(buffer))
                return
            except (AttributeError, OSError, ctypes.ArgumentError, TypeError, ValueError):
                pass
        ctypes.memset(ctypes.addressof(view), 0, len(buffer))
    finally:
        del view


def keypair(algorithm: bytes = ALGORITHM, *, mutable: bool = False):
    """Generate an ML-DSA keypair as raw FIPS 204 byte strings."""
    pub_len, sec_len, _ = _spec_for(algorithm)
    lib, sig = _handle(algorithm)
    public_key = ctypes.create_string_buffer(pub_len)
    secret_key = ctypes.create_string_buffer(sec_len)
    try:
        status = lib.OQS_SIG_keypair(sig, public_key, secret_key)
        if status != OQS_SUCCESS:
            raise LiboqsError(f"liboqs {algorithm.decode('ascii')} key generation failed")
        public_bytes = public_key.raw[:pub_len]
        if mutable:
            secret_bytes = bytearray(sec_len)
            view = _binary(secret_bytes)
            try:
                ctypes.memmove(view, secret_key, sec_len)
            finally:
                del view
        else:
            secret_bytes = secret_key.raw[:sec_len]
        return public_bytes, secret_bytes
    finally:
        _cleanse(lib, secret_key)


def sign(
    secret_key: bytes | bytearray,
    message: bytes,
    context: bytes,
    algorithm: bytes = ALGORITHM,
) -> bytes:
    """Sign ``message`` with ML-DSA and a FIPS 204 context string."""
    _, sec_len, sig_len = _spec_for(algorithm)
    if len(secret_key) != sec_len:
        raise LiboqsError(
            f"{algorithm.decode('ascii')} secret key must be {sec_len} bytes, got {len(secret_key)}"
        )
    lib, sig = _handle(algorithm)
    signature = ctypes.create_string_buffer(sig_len)
    signature_len = ctypes.c_size_t(0)
    borrowed = isinstance(secret_key, bytearray)
    secret_buf = _binary(secret_key) if borrowed else ctypes.create_string_buffer(secret_key, sec_len)
    message_buf = None
    context_buf = None
    try:
        message_buf = _binary(message)
        context_buf = _binary(context)
        status = lib.OQS_SIG_sign_with_ctx_str(
            sig,
            signature,
            ctypes.byref(signature_len),
            message_buf,
            len(message),
            context_buf,
            len(context),
            secret_buf,
        )
    finally:
        try:
            if not borrowed:
                _cleanse(lib, secret_buf)
        finally:
            del secret_buf, message_buf, context_buf
    if status != OQS_SUCCESS or signature_len.value != sig_len:
        raise LiboqsError(f"liboqs {algorithm.decode('ascii')} signing failed")
    return signature.raw[:sig_len]


def verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
    algorithm: bytes = ALGORITHM,
) -> bool:
    """Return True only when liboqs accepts the ML-DSA signature."""
    pub_len, _, sig_len = _spec_for(algorithm)
    if len(public_key) != pub_len or len(signature) != sig_len:
        return False
    lib, sig = _handle(algorithm)
    buffers = []
    try:
        for item in (message, signature, context, public_key):
            buffers.append(_binary(item))
        status = lib.OQS_SIG_verify_with_ctx_str(
            sig,
            buffers[0],
            len(message),
            buffers[1],
            len(signature),
            buffers[2],
            len(context),
            buffers[3],
        )
        return status == OQS_SUCCESS
    finally:
        buffers.clear()


def _handle(algorithm: bytes = ALGORITHM) -> tuple[ctypes.CDLL, int]:
    _spec_for(algorithm)
    lib = _load()
    sig = _SIGS.get(algorithm)
    if sig is None:
        name = algorithm.decode("ascii")
        if not lib.OQS_SIG_alg_is_enabled(algorithm):
            raise LiboqsError(f"liboqs was built without {name}")
        if not lib.OQS_SIG_supports_ctx_str(algorithm):
            raise LiboqsError(f"liboqs {name} does not support FIPS 204 context strings")
        sig = lib.OQS_SIG_new(algorithm)
        if not sig:
            raise LiboqsError(f"liboqs could not construct an {name} signer")
        _SIGS[algorithm] = sig
    return lib, sig


def _load() -> ctypes.CDLL:
    global _LIB
    if _LIB is not None:
        return _LIB
    path = _find_library()
    try:
        lib = ctypes.CDLL(path)
        lib.path = path
        _bind(lib)
        lib.OQS_init()
    except (OSError, AttributeError) as exc:
        raise LiboqsError(f"could not load or bind liboqs at {path}: {exc}") from exc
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


def _is_trusted_library(path: Path) -> bool:
    resolved = _canonical_library(path)
    if resolved is None:
        return False
    in_trusted_dir = False
    for directory in TRUSTED_LIB_DIRS:
        try:
            trusted_dir = directory.resolve(strict=True)
        except OSError:
            continue
        if resolved.is_relative_to(trusted_dir):
            in_trusted_dir = True
            break
    if not in_trusted_dir:
        return False
    try:
        st = resolved.stat()
        dir_st = resolved.parent.stat()
    except OSError:
        return False
    if st.st_uid != 0 or (st.st_mode & 0o022):
        return False
    if dir_st.st_uid != 0 or (dir_st.st_mode & 0o022):
        return False
    return True


def _accept_library(candidate: str, *, allow_untrusted: bool) -> str | None:
    path = Path(candidate)
    if not path.is_absolute():
        # ctypes.util.find_library on Linux returns a SONAME such as
        # liboqs.so.10. Resolve that name only inside trusted directories.
        for directory in TRUSTED_LIB_DIRS:
            accepted = _accept_library(str(directory / candidate), allow_untrusted=False)
            if accepted:
                return accepted
        return None
    resolved = _canonical_library(path)
    if resolved is None:
        return None
    if allow_untrusted or _is_trusted_library(resolved):
        return str(resolved)
    return None


def _find_library() -> str:
    override = os.environ.get("RBO_LIBOQS_PATH")
    if override:
        accepted = _accept_library(override, allow_untrusted=_dev_path_allowed())
        if accepted:
            return accepted
        raise LiboqsError(
            "RBO_LIBOQS_PATH must name a liboqs shared library under a trusted "
            "root-owned system directory (set RBO_LIBOQS_ALLOW_DEV_PATH=1 only "
            "for local development)"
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


def cleanup() -> None:
    # Free cached signature handles. Safe to call repeatedly, including at shutdown.
    try:
        lib = globals().get("_LIB")
        cached = globals().get("_SIGS")
        if not cached:
            return
        handles = list(cached.values())
        cached.clear()
        if lib is None:
            return
        for handle in handles:
            try:
                lib.OQS_SIG_free(handle)
            except Exception:
                # The shared library or interpreter state may already be unloading.
                pass
    except Exception:
        pass


_free_cached_sigs = cleanup
atexit.register(cleanup)


def _bind(lib: ctypes.CDLL) -> None:
    lib.OQS_init.argtypes = []
    lib.OQS_init.restype = None
    lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
    lib.OQS_SIG_supports_ctx_str.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_supports_ctx_str.restype = ctypes.c_bool
    lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_new.restype = ctypes.c_void_p
    lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
    lib.OQS_SIG_free.restype = None
    lib.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.OQS_SIG_keypair.restype = ctypes.c_int
    lib.OQS_SIG_sign_with_ctx_str.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    lib.OQS_SIG_sign_with_ctx_str.restype = ctypes.c_int
    lib.OQS_SIG_verify_with_ctx_str.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    lib.OQS_SIG_verify_with_ctx_str.restype = ctypes.c_int
    lib.OQS_MEM_cleanse.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.OQS_MEM_cleanse.restype = None


def _cleanse(lib: ctypes.CDLL, buf: ctypes.Array) -> None:
    lib.OQS_MEM_cleanse(buf, ctypes.sizeof(buf))
