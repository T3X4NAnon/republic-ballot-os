"""NIST FIPS 204 ML-DSA-65 signing helpers.

This reference implementation uses the pure-Python ``dilithium-py`` library so
auditors can install and inspect the algorithm without a native toolchain.
``dilithium-py`` is an educational implementation and is not constant-time.
Production precinct deployments should substitute a validated, side-channel
resistant ML-DSA-65 implementation that emits the same FIPS 204 key and
signature sizes (public key 1952 bytes, secret key 4032 bytes, signature
3309 bytes).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65

ALGORITHM = "ML-DSA-65"
PUBLIC_KEY_BYTES = 1952
SECRET_KEY_BYTES = 4032
SIGNATURE_BYTES = 3309

# Domain-separation context bound into every Republic Ballot OS signature.
SIGNING_CONTEXT = b"republic-ballot-os-v0.1.1"


def generate_keypair() -> tuple[bytes, bytes]:
    """Return ``(public_key, secret_key)`` as raw FIPS 204 byte strings."""
    public_key, secret_key = ML_DSA_65.keygen()
    _expect_len(public_key, PUBLIC_KEY_BYTES, "public key")
    _expect_len(secret_key, SECRET_KEY_BYTES, "secret key")
    return public_key, secret_key


def sign_bytes(secret_key: bytes, message: bytes, *, deterministic: bool = True) -> bytes:
    """Sign ``message`` with ML-DSA-65.

    Deterministic signing is the default so a precinct can re-derive the same
    bundle signature from the same key and payload during an audit.
    """
    _expect_len(secret_key, SECRET_KEY_BYTES, "secret key")
    signature = ML_DSA_65.sign(
        secret_key,
        message,
        ctx=SIGNING_CONTEXT,
        deterministic=deterministic,
    )
    _expect_len(signature, SIGNATURE_BYTES, "signature")
    return signature


def verify_bytes(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True only when ``signature`` is a valid ML-DSA-65 signature."""
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        return bool(
            ML_DSA_65.verify(
                public_key,
                message,
                signature,
                ctx=SIGNING_CONTEXT,
            )
        )
    except Exception:
        return False


def public_key_fingerprint(public_key: bytes) -> str:
    """SHA3-256 fingerprint of the raw public key, hex-encoded."""
    _expect_len(public_key, PUBLIC_KEY_BYTES, "public key")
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


def _expect_len(data: bytes, expected: int, label: str) -> None:
    if len(data) != expected:
        raise ValueError(f"ML-DSA-65 {label} must be {expected} bytes, got {len(data)}")
