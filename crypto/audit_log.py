"""Append-only SHA3-256 hash-chained precinct audit log and CVR ledger.

Each record commits to the previous record's digest. Any insertion, deletion,
reordering, or payload edit breaks the chain and is reported by ``verify()``.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Iterable

GENESIS_HASH = "0" * 64
HASH_NAME = "SHA3-256"


def canonical_json(value: Any) -> bytes:
    """Serialize JSON in a deterministic form suitable for hashing and signing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha3_256_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class HashChain:
    """Generic append-only SHA3-256 hash chain."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._records: list[dict[str, Any]] = []

    def __len__(self) -> int:
        return len(self._records)

    @property
    def records(self) -> list[dict[str, Any]]:
        return deepcopy(self._records)

    @property
    def head(self) -> str:
        if not self._records:
            return GENESIS_HASH
        return self._records[-1]["hash"]

    def append(self, body: dict[str, Any]) -> dict[str, Any]:
        record = {
            "kind": self.kind,
            "seq": len(self._records),
            "prev_hash": self.head,
            **body,
        }
        record["hash"] = self._digest(record)
        self._records.append(record)
        return deepcopy(record)

    def verify(self, records: Iterable[dict[str, Any]] | None = None) -> tuple[bool, str]:
        chain = list(self._records if records is None else records)
        prev = GENESIS_HASH
        for index, record in enumerate(chain):
            if record.get("kind") != self.kind:
                return False, f"{self.kind} record {index} has unexpected kind"
            if record.get("seq") != index:
                return False, f"{self.kind} record {index} has out-of-order sequence"
            if record.get("prev_hash") != prev:
                return False, f"{self.kind} record {index} prev_hash does not match chain"
            expected = self._digest(record)
            if record.get("hash") != expected:
                return False, f"{self.kind} record {index} hash mismatch (tamper detected)"
            prev = record["hash"]
        return True, f"{self.kind} chain intact ({len(chain)} records)"

    @staticmethod
    def _digest(record: dict[str, Any]) -> str:
        payload = {key: value for key, value in record.items() if key != "hash"}
        return sha3_256_hex(canonical_json(payload))


class AuditLog(HashChain):
    """Precinct event log: open, scan, flag, close, export."""

    def __init__(self) -> None:
        super().__init__("audit")

    def record(self, event: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.append(
            {
                "event": event,
                "recorded_at": utc_now(),
                "payload": payload or {},
            }
        )


class CvrLedger(HashChain):
    """Cast Vote Record ledger. One record per scanned ballot."""

    def __init__(self) -> None:
        super().__init__("cvr")

    def record_cvr(self, cvr: dict[str, Any]) -> dict[str, Any]:
        return self.append({"cvr": cvr, "recorded_at": utc_now()})


def verify_chain(kind: str, records: list[dict[str, Any]]) -> tuple[bool, str]:
    return HashChain(kind).verify(records)
