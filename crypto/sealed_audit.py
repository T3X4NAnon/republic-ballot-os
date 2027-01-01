"""Hiding poll-worker commitments and custody-only name records.

Public bundles and the SHA3-256 audit chain store only a salted commitment
``SHA3-256(salt || canonical_worker_record)``. Poll-worker full names and the
salt live only in a custody file with mode ``0o600``. The public export never
contains a decryption key, salt, or plaintext names.
"""

from __future__ import annotations

import hmac
import json
import secrets
import unicodedata
from pathlib import Path
from typing import Any

from crypto.audit_log import canonical_json, sha3_256_hex
from crypto.durable import UnsafeFileError, read_secure_regular_file

COMMITMENT_FORMAT = "republic-ballot-os-poll-worker-commitment"
CUSTODY_FORMAT = "republic-ballot-os-poll-worker-custody"
CUSTODY_DIR_NAME = "custody"
CUSTODY_FILE_MODE = 0o600
COMMITMENT_HASH_NAME = "SHA3-256"
PUBLIC_COMMITMENT_FIELDS = frozenset({"format", "hash", "kind", "commitment_sha3_256"})
PUBLIC_COMMITMENT_REQUIRED = frozenset({"format", "kind", "commitment_sha3_256"})


class SealedAuditError(ValueError):
    """Raised when a poll-worker commitment or custody record cannot be verified."""


def worker_record(
    kind: str,
    worker_1_full_name: str,
    worker_2_full_name: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if kind not in {"opening", "closing", "clock_review"}:
        raise SealedAuditError(f"unsupported custody record kind: {kind}")
    return {
        "kind": kind,
        "worker_1_full_name": unicodedata.normalize("NFC", worker_1_full_name),
        "worker_2_full_name": unicodedata.normalize("NFC", worker_2_full_name),
        **(extra or {}),
    }


def commitment_digest(salt: bytes, record: dict[str, Any]) -> str:
    """Return the hiding commitment SHA3-256(salt || canonical_worker_record)."""
    return sha3_256_hex(salt + canonical_json(record))


def commit_poll_workers(
    kind: str,
    worker_1_full_name: str,
    worker_2_full_name: str,
    extra: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create a public commitment and a custody-only record for two full names."""
    salt = secrets.token_bytes(32)
    record = worker_record(kind, worker_1_full_name, worker_2_full_name, extra)
    digest = commitment_digest(salt, record)
    public = {
        "format": COMMITMENT_FORMAT,
        "hash": COMMITMENT_HASH_NAME,
        "kind": kind,
        "commitment_sha3_256": digest,
    }
    custody = {
        "format": CUSTODY_FORMAT,
        "hash": COMMITMENT_HASH_NAME,
        "kind": kind,
        "salt_hex": salt.hex(),
        "record": record,
        "commitment_sha3_256": digest,
    }
    return public, custody


def public_commitment_view(commitment: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(commitment, dict):
        return None
    return {
        "format": commitment.get("format"),
        "kind": commitment.get("kind"),
        "commitment_sha3_256": commitment.get("commitment_sha3_256"),
    }


def custody_filename(kind: str) -> str:
    return f"{kind}_poll_workers.json"


def load_custody_record(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    try:
        payload = json.loads(read_secure_regular_file(target, secret=True).decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, UnsafeFileError) as exc:
        raise SealedAuditError(f"could not read custody file {target.name}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SealedAuditError("custody file is not a JSON object")
    return payload


def verify_commitment_against_custody(
    public: dict[str, Any] | None,
    custody: dict[str, Any] | None,
    *,
    expected_kind: str | None = None,
) -> tuple[bool, str]:
    """Check that a custody record opens to the public commitment."""
    if not isinstance(public, dict):
        return False, "public poll-worker commitment is missing"
    if not isinstance(custody, dict):
        return False, "custody poll-worker record is missing"
    if public.get("format") != COMMITMENT_FORMAT:
        return False, "unexpected public commitment format"
    if custody.get("format") != CUSTODY_FORMAT:
        return False, "unexpected custody record format"
    kind = str(public.get("kind") or "")
    if expected_kind and kind != expected_kind:
        return False, f"commitment kind is not {expected_kind}"
    if custody.get("kind") != kind:
        return False, "custody record kind does not match the public commitment"
    record = custody.get("record")
    if not isinstance(record, dict):
        return False, "custody record is missing the worker payload"
    worker_1 = str(record.get("worker_1_full_name") or "").strip()
    worker_2 = str(record.get("worker_2_full_name") or "").strip()
    if not worker_1 or not worker_2:
        return False, "custody record is missing poll-worker full names"
    try:
        salt = bytes.fromhex(str(custody.get("salt_hex") or ""))
    except ValueError:
        return False, "custody record salt is invalid"
    if len(salt) < 16:
        return False, "custody record salt is too short"
    actual = commitment_digest(salt, record)
    declared_public = str(public.get("commitment_sha3_256") or "")
    declared_custody = str(custody.get("commitment_sha3_256") or "")
    if not declared_public or not hmac.compare_digest(actual, declared_public):
        return False, "custody record does not match the public commitment"
    if declared_custody and not hmac.compare_digest(actual, declared_custody):
        return False, "custody record commitment hash mismatch (tamper detected)"
    return True, declared_public


def inspect_custody_record(
    public: dict[str, Any] | None,
    custody: dict[str, Any] | None,
    *,
    expected_kind: str | None = None,
) -> dict[str, Any]:
    """Recover poll-worker names only after the commitment matches the custody file."""
    ok, detail = verify_commitment_against_custody(public, custody, expected_kind=expected_kind)
    if not ok:
        raise SealedAuditError(detail)
    record = dict((custody or {}).get("record") or {})
    return record


def _walk_keys(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.append(str(key))
            found.extend(_walk_keys(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_walk_keys(item))
    return found


def public_commitment_allowlist_ok(commitment: dict[str, Any] | None) -> tuple[bool, str]:
    """Accept only the public commitment fields that may appear in a bundle."""
    if not isinstance(commitment, dict):
        return False, "public poll-worker commitment is missing"
    extra = set(commitment) - PUBLIC_COMMITMENT_FIELDS
    if extra:
        return False, f"public commitment contains unexpected fields: {sorted(extra)}"
    missing = PUBLIC_COMMITMENT_REQUIRED - set(commitment)
    if missing:
        return False, f"public commitment is missing fields: {sorted(missing)}"
    return True, "public commitment fields are allowlisted"


def public_payload_leaks_custody(payload: dict[str, Any]) -> str | None:
    """Return a leak description if a public payload contains custody secrets."""
    commitments = payload.get("poll_worker_commitments")
    if isinstance(commitments, dict):
        extra_kinds = set(commitments) - {"opening", "closing", "clock_review"}
        if extra_kinds:
            return f"unexpected commitment kinds: {sorted(extra_kinds)}"
        for kind, block in commitments.items():
            ok, detail = public_commitment_allowlist_ok(block if isinstance(block, dict) else None)
            if not ok:
                return f"{kind}: {detail}"
    forbidden = {
        "key_hex",
        "salt_hex",
        "worker_1_full_name",
        "worker_2_full_name",
        "ciphertext_hex",
        "record",
    }
    for key in _walk_keys(payload):
        if key in forbidden:
            return key
    return None
