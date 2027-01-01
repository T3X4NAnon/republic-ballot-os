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


def test_verification_propagates_liboqs_errors(monkeypatch):
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"audit")

    def broken(*args, **kwargs):
        raise liboqs.LiboqsError("broken liboqs runtime")

    monkeypatch.setattr(liboqs, "verify", broken)
    with pytest.raises(liboqs.LiboqsError, match="broken liboqs runtime"):
        verify_bytes(public_key, b"audit", signature)


@pytest.mark.parametrize("error", [TypeError("bad input"), ValueError("bad encoding")])
def test_verification_returns_false_for_invalid_input_errors(monkeypatch, error):
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"audit")

    def invalid(*args, **kwargs):
        raise error

    monkeypatch.setattr(liboqs, "verify", invalid)
    assert verify_bytes(public_key, b"audit", signature) is False


def test_verification_rejects_malformed_inputs():
    public_key, secret_key = generate_keypair()
    signature = sign_bytes(secret_key, b"audit")
    assert verify_bytes(None, b"audit", signature) is False
    assert verify_bytes(b"short", b"audit", signature) is False
    assert verify_bytes(public_key, "audit", signature) is False
    assert verify_bytes(public_key, b"audit", signature[:-1]) is False
    assert verify_bytes(public_key, b"audit", signature, context="bad") is False
    assert verify_bytes(public_key, b"audit", signature, context=b"x" * 256) is False
    assert verify_bytes(public_key, b"audit", signature, algorithm=["ML-DSA-87"]) is False


def test_bundle_audit_reports_broken_liboqs(session, monkeypatch, tmp_path, capsys):
    import json
    from crypto import verify_bundle as verifier

    session.open_precinct()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = session.export_bundle()
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")

    def broken():
        raise liboqs.LiboqsError("liboqs unavailable")

    monkeypatch.setattr(liboqs, "_load", broken)
    with pytest.raises(liboqs.LiboqsError, match="liboqs unavailable"):
        verifier.verify_bundle(bundle)
    assert verifier.main([str(path)]) == 2
    assert "ERROR: liboqs unavailable" in capsys.readouterr().err


def test_liboqs_ffi_contracts_are_explicit():
    import ctypes

    lib = liboqs._load()
    contracts = {
        "OQS_init": (0, None),
        "OQS_SIG_alg_is_enabled": (1, ctypes.c_int),
        "OQS_SIG_supports_ctx_str": (1, ctypes.c_bool),
        "OQS_SIG_new": (1, ctypes.c_void_p),
        "OQS_SIG_free": (1, None),
        "OQS_SIG_keypair": (3, ctypes.c_int),
        "OQS_SIG_sign_with_ctx_str": (8, ctypes.c_int),
        "OQS_SIG_verify_with_ctx_str": (8, ctypes.c_int),
        "OQS_MEM_cleanse": (2, None),
    }
    for name, (count, restype) in contracts.items():
        function = getattr(lib, name)
        assert isinstance(function.argtypes, list) and len(function.argtypes) == count, name
        assert function.restype is restype, name


def test_cleanup_frees_cached_handles_and_allows_reuse(monkeypatch):
    public_key, secret_key = generate_keypair()
    generate_keypair(algorithm=LEGACY_ALGORITHM)
    actual_free = liboqs._load().OQS_SIG_free
    freed = []
    expected = set(liboqs._SIGS.values())

    def tracking_free(handle):
        freed.append(handle)
        actual_free(handle)

    class Proxy:
        OQS_SIG_free = staticmethod(tracking_free)

    with monkeypatch.context() as patch:
        patch.setattr(liboqs, "_LIB", Proxy())
        liboqs.cleanup()
        liboqs.cleanup()
    assert set(freed) == expected
    assert len(freed) == len(expected)
    assert liboqs._SIGS == {}
    signature = sign_bytes(secret_key, b"after cleanup")
    assert verify_bytes(public_key, b"after cleanup", signature)


def test_cleanup_suppresses_unloading_errors(monkeypatch):
    class Unloaded:
        def __getattr__(self, name):
            raise AttributeError(name)

    with monkeypatch.context() as patch:
        patch.setattr(liboqs, "_LIB", Unloaded())
        patch.setattr(liboqs, "_SIGS", {b"ML-DSA-87": 1})
        liboqs.cleanup()
        assert liboqs._SIGS == {}


def test_cleanup_runs_at_interpreter_exit():
    import subprocess

    code = chr(10).join([
        "from crypto import liboqs, pq_sign",
        "session_public, session_key = pq_sign.generate_keypair()",
        "lib = liboqs._load()",
        "real = lib.OQS_SIG_free",
        "class Proxy:",
        "    def OQS_SIG_free(self, handle):",
        "        real(handle)",
        "        print('freed', flush=True)",
        "liboqs._LIB = Proxy()",
    ])
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "freed", result


def test_mutable_keys_sign_and_wipe():
    _, default_secret = generate_keypair()
    assert isinstance(default_secret, bytes)
    public_key, secret_key = generate_keypair(mutable=True)
    assert isinstance(secret_key, bytearray) and any(secret_key)
    for message in (b"", b"message" + bytes([0]) + b"with nul"):
        signature = sign_bytes(secret_key, message)
        assert verify_bytes(public_key, message, signature)
        assert verify_bytes(bytearray(public_key), bytearray(message), bytearray(signature))
    liboqs.wipe(secret_key)
    assert secret_key == bytearray(SECRET_KEY_BYTES)


def test_session_wipes_key_on_close_and_reset(session, mock_sane_scanner):
    from crypto.verify_bundle import verify_bundle

    session.open_precinct()
    key = session.secret_key
    assert isinstance(key, bytearray) and any(key)
    session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    assert session.secret_key is None
    assert key == bytearray(len(key))
    assert verify_bundle(session.export_bundle(), allow_legacy=False)["ok"]
    session.reprint_tape("closing")

    from tabulator.session import SessionError

    with pytest.raises(SessionError, match="locked"):
        session.open_precinct()
    session.reset()
    assert session.secret_key is None
    assert key == bytearray(len(key))


def test_failed_close_keeps_key_for_retry(session, monkeypatch):
    import tabulator.session as session_module

    session.open_precinct()
    key = session.secret_key

    def fail(*args, **kwargs):
        raise OSError("storage unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(session_module, "write_fsync", fail)
        with pytest.raises(session_module.StorageError):
            session.close_precinct("Sam Patel", "Casey Nguyen")
    assert session.secret_key is key and any(key)
    session.close_precinct("Sam Patel", "Casey Nguyen")
    assert session.secret_key is None
    assert key == bytearray(len(key))
