"""Append-only SHA3-256 hash-chained precinct audit log.

The audit log records system and session events only: boot clock checks,
poll-worker clock confirmation, precinct open, zero tape printed, hardware
or storage errors, unauthorized USB insertions and alert dismissals,
closing sign-off, and precinct close. Cast Vote Records are not chained in
scan order; see ``crypto.cvr``. Per-ballot acceptance is persisted as a
shuffled signed snapshot, not as a timestamped audit event.

Every record carries a strictly increasing sequence number and a kernel
CLOCK_MONOTONIC timestamp so event order never depends only on wall-clock
time.
"""

from __future__ import annotations

import hashlib
import json
import time
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Iterable

GENESIS_HASH = "0" * 64
HASH_NAME = "SHA3-256"


class MonotonicClockError(RuntimeError):
    """Raised when CLOCK_MONOTONIC fails to advance between audit records."""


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
    try:
        from tabulator.clock import utc_now_iso

        return utc_now_iso()
    except Exception:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def monotonic_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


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
        previous_mono = 0
        if self._records:
            previous_mono = int(self._records[-1].get("monotonic_ns") or 0)
        stamp = monotonic_ns()
        if self._records and stamp <= previous_mono:
            raise MonotonicClockError(
                "CLOCK_MONOTONIC did not advance; refusing to forge a later timestamp"
            )
        record = {
            "kind": self.kind,
            "seq": len(self._records),
            "prev_hash": self.head,
            "monotonic_ns": stamp,
            **body,
        }
        record["hash"] = self._digest(record)
        self._records.append(record)
        return deepcopy(record)

    def verify(self, records: Iterable[dict[str, Any]] | None = None) -> tuple[bool, str]:
        chain = list(self._records if records is None else records)
        prev = GENESIS_HASH
        previous_mono: int | None = None
        for index, record in enumerate(chain):
            if record.get("kind") != self.kind:
                return False, f"{self.kind} record {index} has unexpected kind"
            if record.get("seq") != index:
                return False, f"{self.kind} record {index} has out-of-order sequence"
            if record.get("prev_hash") != prev:
                return False, f"{self.kind} record {index} prev_hash does not match chain"
            mono = record.get("monotonic_ns")
            if not isinstance(mono, int) or mono < 0:
                return False, f"{self.kind} record {index} is missing a monotonic timestamp"
            if previous_mono is not None and mono <= previous_mono:
                return False, f"{self.kind} record {index} monotonic timestamp did not increase"
            expected = self._digest(record)
            if record.get("hash") != expected:
                return False, f"{self.kind} record {index} hash mismatch (tamper detected)"
            prev = record["hash"]
            previous_mono = mono
        return True, f"{self.kind} chain intact ({len(chain)} records)"

    @staticmethod
    def _digest(record: dict[str, Any]) -> str:
        payload = {key: value for key, value in record.items() if key != "hash"}
        return sha3_256_hex(canonical_json(payload))


class AuditLog(HashChain):
    """Precinct event log for system and session events."""

    def __init__(self) -> None:
        super().__init__("audit")

    def record(self, event: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = {
            "event": event,
            "recorded_at": utc_now(),
            "payload": payload or {},
        }
        try:
            return self.append(body)
        except MonotonicClockError as exc:
            if event != "MONOTONIC_CLOCK_FAULT":
                try:
                    self.append(
                        {
                            "event": "MONOTONIC_CLOCK_FAULT",
                            "recorded_at": utc_now(),
                            "payload": {
                                "detail": str(exc),
                                "failed_event": event,
                            },
                        }
                    )
                except MonotonicClockError:
                    pass
            raise


def verify_chain(kind: str, records: list[dict[str, Any]]) -> tuple[bool, str]:
    return HashChain(kind).verify(records)
