import sys

import pytest

from crypto import liboqs
from crypto.pq_sign import (
    ALGORITHM,
    LEGACY_ALGORITHM,
    LEGACY_SIGNING_CONTEXT,
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    SIGNATURE_BYTES,
    SIGNING_CONTEXT,
    algorithm_sizes,
    generate_keypair,
    public_key_fingerprint,
    sign_bytes,
    verify_bytes,
)


def test_mldsa87_key_and_signature_sizes():
    assert ALGORITHM == "ML-DSA-87"
    assert (PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES) == (2592, 4896, 4627)
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"precinct-bundle")
    assert len(public_key) == 2592
    assert len(secret_key) == 4896
    assert len(signature) == 4627


def test_mldsa87_sign_and_verify():
    public_key, secret_key = generate_keypair()
    message = b"republic-ballot-os tally"
    signature = sign_bytes(secret_key, message)
    assert verify_bytes(public_key, message, signature) is True


def test_mldsa87_rejects_one_byte_tampered_message():
    public_key, secret_key = generate_keypair()
    original = b"original tally payload"
    signature = sign_bytes(secret_key, original)
    tampered = bytearray(original)
    tampered[-1] ^= 0x01
    assert verify_bytes(public_key, bytes(tampered), signature) is False


def test_mldsa87_rejects_one_byte_tampered_signature():
    public_key, secret_key = generate_keypair()
    signature = bytearray(sign_bytes(secret_key, b"original tally"))
    signature[0] ^= 0x01
    assert verify_bytes(public_key, b"original tally", bytes(signature)) is False


def test_mldsa87_rejects_wrong_key():
    public_key, secret_key = generate_keypair()
    other_public, _ = generate_keypair()
    signature = sign_bytes(secret_key, b"original tally")
    assert verify_bytes(other_public, b"original tally", signature) is False
    assert public_key_fingerprint(public_key) != public_key_fingerprint(other_public)


def test_hedged_signatures_verify():
    public_key, secret_key = generate_keypair()
    first = sign_bytes(secret_key, b"same payload")
    second = sign_bytes(secret_key, b"same payload")
    assert verify_bytes(public_key, b"same payload", first) is True
    assert verify_bytes(public_key, b"same payload", second) is True


def test_domain_separation_context_is_enforced():
    public_key, secret_key = generate_keypair()
    msg = b"context-bound-payload"
    sig = sign_bytes(secret_key, msg)
    assert verify_bytes(public_key, msg, sig, context=SIGNING_CONTEXT) is True
    assert verify_bytes(public_key, msg, sig, context=b"wrong-context") is False
    assert verify_bytes(public_key, msg, sig, context=LEGACY_SIGNING_CONTEXT) is False


def test_legacy_mldsa65_compatibility_and_cross_algorithm_rejection():
    pub65, sec65 = generate_keypair(algorithm=LEGACY_ALGORITHM)
    assert (len(pub65), len(sec65)) == (1952, 4032)
    sig65 = sign_bytes(sec65, b"legacy-v014-bundle", algorithm=LEGACY_ALGORITHM)
    assert len(sig65) == 3309
    assert verify_bytes(pub65, b"legacy-v014-bundle", sig65, algorithm=LEGACY_ALGORITHM) is True
    assert len(public_key_fingerprint(pub65, algorithm=LEGACY_ALGORITHM)) == 64

    # Cross-algorithm downgrade / confusion must fail closed
    assert verify_bytes(pub65, b"legacy-v014-bundle", sig65, algorithm=ALGORITHM) is False
    pub87, sec87 = generate_keypair(algorithm=ALGORITHM)
    sig87 = sign_bytes(sec87, b"cnsa2-bundle", algorithm=ALGORITHM)
    assert verify_bytes(pub87, b"cnsa2-bundle", sig87, algorithm=LEGACY_ALGORITHM) is False

    # Classical / unknown algorithms must be rejected
    assert verify_bytes(pub87, b"cnsa2-bundle", sig87, algorithm="Ed25519") is False
    with pytest.raises(ValueError):
        algorithm_sizes("Ed25519")


def test_signer_uses_liboqs_not_dilithium():
    assert "dilithium_py" not in sys.modules
    assert liboqs.ALGORITHM == b"ML-DSA-87"
    assert liboqs.LEGACY_ALGORITHM == b"ML-DSA-65"
    assert liboqs.library_path()
