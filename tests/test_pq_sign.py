from crypto.pq_sign import (
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    SIGNATURE_BYTES,
    generate_keypair,
    public_key_fingerprint,
    sign_bytes,
    verify_bytes,
)


def test_mldsa65_key_and_signature_sizes():
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"precinct-bundle")
    assert len(public_key) == PUBLIC_KEY_BYTES
    assert len(secret_key) == SECRET_KEY_BYTES
    assert len(signature) == SIGNATURE_BYTES


def test_mldsa65_sign_and_verify():
    public_key, secret_key = generate_keypair()
    message = b"republic-ballot-os tally"
    signature = sign_bytes(secret_key, message)
    assert verify_bytes(public_key, message, signature) is True


def test_mldsa65_rejects_tampered_message():
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"original tally")
    assert verify_bytes(public_key, b"altered tally", signature) is False


def test_mldsa65_rejects_tampered_signature():
    public_key, secret_key = generate_keypair()
    signature = bytearray(sign_bytes(secret_key, b"original tally"))
    signature[0] ^= 0xFF
    assert verify_bytes(public_key, b"original tally", bytes(signature)) is False


def test_mldsa65_rejects_wrong_key():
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


def test_signer_uses_liboqs_not_dilithium():
    import sys

    from crypto import liboqs

    assert "dilithium_py" not in sys.modules
    assert liboqs.ALGORITHM == b"ML-DSA-65"
    assert liboqs.library_path()
