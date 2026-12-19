"""NIST FIPS 204 ML-DSA-65 signing helpers.

Signing uses Open Quantum Safe's compiled, constant-time C ``liboqs``
implementation of ML-DSA-65 (``OQS_SIG_alg_ml_dsa_65``) through the small
``crypto.liboqs`` ctypes wrapper. Key and signature sizes remain the FIPS 204
values: public key 1952 bytes, secret key 4032 bytes, signature 3309 bytes.

liboqs emits FIPS 204 hedged (randomized) signatures. Verification depends
only on the public key, message, context string, and signature bytes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from crypto import liboqs

ALGORITHM = "ML-DSA-65"
PUBLIC_KEY_BYTES = liboqs.PUBLIC_KEY_BYTES
SECRET_KEY_BYTES = liboqs.SECRET_KEY_BYTES
SIGNATURE_BYTES = liboqs.SIGNATURE_BYTES

# Domain-separation context bound into every Republic Ballot OS signature.
SIGNING_CONTEXT = b"republic-ballot-os-v0.1.2"


def generate_keypair() -> tuple[bytes, bytes]:
    """Return ``(public_key, secret_key)`` as raw FIPS 204 byte strings."""
    public_key, secret_key = liboqs.keypair()
    _expect_len(public_key, PUBLIC_KEY_BYTES, "public key")
    _expect_len(secret_key, SECRET_KEY_BYTES, "secret key")
    return public_key, secret_key


def sign_bytes(secret_key: bytes, message: bytes, *, deterministic: bool = False) -> bytes:
    """Sign ``message`` with ML-DSA-65.

    ``deterministic`` is accepted for call-site compatibility. liboqs implements
    FIPS 204 hedged signing, so two signatures of the same payload may differ
    and both still verify.
    """
    del deterministic
    _expect_len(secret_key, SECRET_KEY_BYTES, "secret key")
    signature = liboqs.sign(secret_key, message, SIGNING_CONTEXT)
    _expect_len(signature, SIGNATURE_BYTES, "signature")
    return signature


def verify_bytes(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True only when ``signature`` is a valid ML-DSA-65 signature."""
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        return bool(liboqs.verify(public_key, message, signature, SIGNING_CONTEXT))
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
