"""Sealed poll-worker audit envelopes for Republic Ballot OS.

Opening and closing sign-off records keep the two poll workers' full names
inside a sealed envelope. The public SHA3-256 audit chain stores only the
envelope hash. Public tapes and the kiosk screen never print those names.
An official audit, recount, or legal investigation can open the sealed
record and confirm that the recovered names still match the hash.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from crypto.audit_log import canonical_json, sha3_256_hex

SEALED_FORMAT = "republic-ballot-os-sealed-poll-workers"
SEALED_HASH_NAME = "SHA3-256"


class SealedAuditError(ValueError):
    """Raised when a sealed poll-worker envelope cannot be opened or verified."""


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    produced = 0
    while produced < length:
        block = hashlib.sha3_256(key + nonce + counter.to_bytes(8, "big")).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _mac(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    return hmac.new(key, nonce + ciphertext, hashlib.sha3_256).hexdigest()


def seal_poll_workers(
    kind: str,
    worker_1_full_name: str,
    worker_2_full_name: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Encrypt two poll-worker full names into a sealed audit envelope."""
    if kind not in {"opening", "closing", "clock_review"}:
        raise SealedAuditError(f"unsupported sealed record kind: {kind}")
    payload = {
        "kind": kind,
        "worker_1_full_name": worker_1_full_name,
        "worker_2_full_name": worker_2_full_name,
        **(extra or {}),
    }
    plaintext = canonical_json(payload)
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(16)
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, _keystream(key, nonce, len(plaintext))))
    envelope = {
        "format": SEALED_FORMAT,
        "hash": SEALED_HASH_NAME,
        "kind": kind,
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "mac_hex": _mac(key, nonce, ciphertext),
        "key_hex": key.hex(),
    }
    envelope["envelope_sha3_256"] = envelope_digest(envelope)
    return envelope


def envelope_digest(envelope: dict[str, Any]) -> str:
    """Hash every sealed-envelope field except the digest itself."""
    body = {key: value for key, value in envelope.items() if key != "envelope_sha3_256"}
    return sha3_256_hex(canonical_json(body))


def public_envelope_view(envelope: dict[str, Any]) -> dict[str, Any]:
    """Return the public hash binding without names or the sealing key."""
    return {
        "format": envelope.get("format"),
        "kind": envelope.get("kind"),
        "envelope_sha3_256": envelope.get("envelope_sha3_256"),
    }


def inspect_sealed_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Open a sealed envelope for an official audit inspection.

    Returns the recovered poll-worker full names after checking the MAC and
    the envelope hash. This is the audit-only recovery path.
    """
    if not isinstance(envelope, dict):
        raise SealedAuditError("sealed envelope is missing")
    if envelope.get("format") != SEALED_FORMAT:
        raise SealedAuditError("unexpected sealed envelope format")
    declared = str(envelope.get("envelope_sha3_256") or "")
    actual = envelope_digest(envelope)
    if declared != actual:
        raise SealedAuditError("sealed envelope hash mismatch (tamper detected)")
    try:
        key = bytes.fromhex(str(envelope["key_hex"]))
        nonce = bytes.fromhex(str(envelope["nonce_hex"]))
        ciphertext = bytes.fromhex(str(envelope["ciphertext_hex"]))
    except (KeyError, ValueError) as exc:
        raise SealedAuditError("sealed envelope is incomplete") from exc
    expected_mac = _mac(key, nonce, ciphertext)
    if not hmac.compare_digest(expected_mac, str(envelope.get("mac_hex") or "")):
        raise SealedAuditError("sealed envelope MAC mismatch (tamper detected)")
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, _keystream(key, nonce, len(ciphertext))))
    try:
        import json

        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SealedAuditError("sealed envelope could not be opened") from exc
    if not isinstance(payload, dict):
        raise SealedAuditError("sealed envelope payload is not an object")
    worker_1 = str(payload.get("worker_1_full_name") or "").strip()
    worker_2 = str(payload.get("worker_2_full_name") or "").strip()
    if not worker_1 or not worker_2:
        raise SealedAuditError("sealed envelope is missing poll-worker full names")
    return payload


def verify_sealed_envelope(
    envelope: dict[str, Any] | None,
    expected_hash: str | None,
    *,
    expected_kind: str | None = None,
) -> tuple[bool, str]:
    """Check that a sealed envelope matches the hash stored in the audit chain."""
    if not isinstance(envelope, dict):
        return False, "sealed poll-worker envelope is missing"
    try:
        recovered = inspect_sealed_envelope(envelope)
    except SealedAuditError as exc:
        return False, str(exc)
    digest = str(envelope.get("envelope_sha3_256") or "")
    if expected_hash and digest != expected_hash:
        return False, "sealed envelope hash does not match the audit chain"
    if expected_kind and recovered.get("kind") != expected_kind:
        return False, f"sealed envelope kind is not {expected_kind}"
    return True, digest
