"""NIST FIPS 204 ML-DSA-87 (CNSA 2.0) signing helpers with legacy ML-DSA-65 verification.

Signing uses Open Quantum Safe's compiled, constant-time C ``liboqs``
implementation of ML-DSA-87 (``OQS_SIG_alg_ml_dsa_87``, NSA CNSA 2.0 / NIST
Security Category 5) through the small ``crypto.liboqs`` ctypes wrapper.
FIPS 204 sizes for ML-DSA-87: public key 2592 bytes, secret key 4896 bytes,
signature 4627 bytes.

Legacy v0.1.0-v0.1.4 bundles signed with ML-DSA-65 (public key 1952 bytes,
secret key 4032 bytes, signature 3309 bytes) remain verifiable offline by
passing ``algorithm="ML-DSA-65"``. Distinct FIPS 204 context strings and
strict length checks prevent cross-algorithm confusion or downgrade attacks.

liboqs emits FIPS 204 hedged (randomized) signatures. Verification depends
only on the public key, message, context string, and signature bytes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal, overload

from crypto import liboqs

ALGORITHM = "ML-DSA-87"
LEGACY_ALGORITHM = "ML-DSA-65"
SUPPORTED_ALGORITHMS = (ALGORITHM, LEGACY_ALGORITHM)

PUBLIC_KEY_BYTES = liboqs.PUBLIC_KEY_BYTES
SECRET_KEY_BYTES = liboqs.SECRET_KEY_BYTES
SIGNATURE_BYTES = liboqs.SIGNATURE_BYTES

# Domain-separation contexts bound into every Republic Ballot OS signature.
SIGNING_CONTEXT = b"republic-ballot-os-ml-dsa-87"
LEGACY_SIGNING_CONTEXT = b"republic-ballot-os-v0.1.4"
SIGNING_CONTEXTS: dict[str, bytes] = {
    ALGORITHM: SIGNING_CONTEXT,
    LEGACY_ALGORITHM: LEGACY_SIGNING_CONTEXT,
}


def algorithm_sizes(algorithm: str = ALGORITHM) -> tuple[int, int, int]:
    """Return ``(public_key_bytes, secret_key_bytes, signature_bytes)`` for ``algorithm``."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported signing algorithm: {algorithm!r}")
    return liboqs.ALGORITHM_SPECS[algorithm.encode("ascii")]


@overload
def generate_keypair(*, algorithm: str = ..., mutable: Literal[False] = ...) -> tuple[bytes, bytes]: ...
@overload
def generate_keypair(*, algorithm: str = ..., mutable: Literal[True]) -> tuple[bytes, bytearray]: ...
def generate_keypair(*, algorithm: str = ALGORITHM, mutable: bool = False) -> tuple[bytes, bytes | bytearray]:
    """Return ``(public_key, secret_key)`` as raw FIPS 204 byte strings."""
    pub_len, sec_len, _ = algorithm_sizes(algorithm)
    if mutable:
        public_key, secret_key = liboqs.keypair(algorithm.encode("ascii"), mutable=True)
    else:
        public_key, secret_key = liboqs.keypair(algorithm.encode("ascii"))
    try:
        _expect_len(public_key, pub_len, "public key", algorithm)
        _expect_len(secret_key, sec_len, "secret key", algorithm)
    except ValueError:
        if isinstance(secret_key, bytearray):
            liboqs.wipe(secret_key)
        raise
    return public_key, secret_key


def sign_bytes(
    secret_key: bytes | bytearray,
    message: bytes,
    *,
    deterministic: bool = False,
    algorithm: str = ALGORITHM,
    context: bytes | None = None,
) -> bytes:
    """Sign ``message`` with ML-DSA-87 (default) or an explicitly named supported algorithm.

    ``deterministic`` is accepted for call-site compatibility. liboqs implements
    FIPS 204 hedged signing, so two signatures of the same payload may differ
    and both still verify.
    """
    del deterministic
    _, sec_len, sig_len = algorithm_sizes(algorithm)
    _expect_len(secret_key, sec_len, "secret key", algorithm)
    ctx = SIGNING_CONTEXTS[algorithm] if context is None else context
    signature = liboqs.sign(secret_key, message, ctx, algorithm.encode("ascii"))
    _expect_len(signature, sig_len, "signature", algorithm)
    return signature


def verify_bytes(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    algorithm: str = ALGORITHM,
    context: bytes | None = None,
) -> bool:
    """Return True only when ``signature`` is a valid FIPS 204 ML-DSA signature."""
    try:
        if not isinstance(algorithm, str) or algorithm not in SUPPORTED_ALGORITHMS:
            return False
        pub_len, _, sig_len = algorithm_sizes(algorithm)
        if not all(isinstance(item, (bytes, bytearray)) for item in (public_key, message, signature)):
            return False
        if len(public_key) != pub_len or len(signature) != sig_len:
            return False
        ctx = SIGNING_CONTEXTS[algorithm] if context is None else context
        if not isinstance(ctx, (bytes, bytearray)) or len(ctx) > 255:
            return False
        return bool(
            liboqs.verify(public_key, message, signature, ctx, algorithm.encode("ascii"))
        )
    except liboqs.LiboqsError:
        raise
    except (TypeError, ValueError, OverflowError):
        return False


def public_key_fingerprint(public_key: bytes, *, algorithm: str = ALGORITHM) -> str:
    """SHA3-256 fingerprint of the raw public key, hex-encoded."""
    pub_len, _, _ = algorithm_sizes(algorithm)
    _expect_len(public_key, pub_len, "public key", algorithm)
    return hashlib.sha3_256(public_key).hexdigest()


def encode_hex(data: bytes) -> str:
    return data.hex()


def decode_hex(text: str) -> bytes:
    return bytes.fromhex(text.strip())


def write_key(path: Path, key: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(encode_hex(key) + "\n", encoding="ascii")
    path.chmod(0o600)


def read_key(path: Path) -> bytes:
    return decode_hex(path.read_text(encoding="ascii"))


def _expect_len(data: bytes, expected: int, label: str, algorithm: str = ALGORITHM) -> None:
    if len(data) != expected:
        raise ValueError(f"{algorithm} {label} must be {expected} bytes, got {len(data)}")
