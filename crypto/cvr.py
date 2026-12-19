"""Ballot-secret Cast Vote Record export helpers.

Exported CVRs are an unordered set. Sequential scan numbers, per-ballot
timestamps, and ``prev_hash`` links are omitted so an observer who notes
voter arrival order cannot map a published CVR back to a voter.
"""

from __future__ import annotations

import secrets
from copy import deepcopy
from typing import Any, Iterable

from crypto.audit_log import canonical_json, sha3_256_hex

FORBIDDEN_EXPORT_FIELDS = frozenset(
    {
        "prev_hash",
        "seq",
        "recorded_at",
        "scanned_at",
        "timestamp",
        "ballot_id",
        "scan_number",
        "scan",
    }
)


def shuffle_cvrs(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a cryptographically shuffled copy of ``records``."""
    shuffled = [deepcopy(item) for item in records]
    secrets.SystemRandom().shuffle(shuffled)
    return shuffled


def strip_cvr_for_export(cvr_body: dict[str, Any]) -> dict[str, Any]:
    """Drop order-revealing fields from a Cast Vote Record body."""
    body = deepcopy(cvr_body)
    for field in FORBIDDEN_EXPORT_FIELDS:
        body.pop(field, None)
    return body


def make_exported_cvr(cvr_body: dict[str, Any]) -> dict[str, Any]:
    """Wrap a CVR body with an independent SHA3-256 content hash."""
    record = {"kind": "cvr", "cvr": strip_cvr_for_export(cvr_body)}
    record["hash"] = sha3_256_hex(canonical_json(record))
    return record


def prepare_exported_cvrs(cvr_bodies: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Hash each CVR, then cryptographically shuffle the exported list."""
    exported = [make_exported_cvr(body) for body in cvr_bodies]
    return shuffle_cvrs(exported)


def verify_exported_cvrs(records: list[dict[str, Any]] | None) -> tuple[bool, str]:
    """Verify shuffled CVRs: content hashes only, no scan-order metadata."""
    if not isinstance(records, list):
        return False, "CVR list missing"
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            return False, f"CVR {index} is not an object"
        leaked = _leaked_fields(record)
        if leaked:
            return False, f"CVR {index} contains order-revealing field {sorted(leaked)[0]}"
        if record.get("kind") != "cvr":
            return False, f"CVR {index} has unexpected kind"
        payload = {key: value for key, value in record.items() if key != "hash"}
        expected = sha3_256_hex(canonical_json(payload))
        if record.get("hash") != expected:
            return False, f"CVR {index} hash mismatch (tamper detected)"
        cvr = record.get("cvr")
        if not isinstance(cvr, dict):
            return False, f"CVR {index} missing cvr object"
        if "contests" not in cvr or "ballot_status" not in cvr:
            return False, f"CVR {index} missing required fields"
        if "image_sha3_256" not in cvr:
            return False, f"CVR {index} missing image digest"
    return True, f"shuffled CVR set intact ({len(records)} records)"


def _leaked_fields(record: dict[str, Any]) -> set[str]:
    leaked = {field for field in FORBIDDEN_EXPORT_FIELDS if field in record}
    cvr = record.get("cvr")
    if isinstance(cvr, dict):
        leaked.update(field for field in FORBIDDEN_EXPORT_FIELDS if field in cvr)
    return leaked
