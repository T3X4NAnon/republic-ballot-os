"""In-memory precinct session: open, scan, tally, close, and export."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import weakref
from datetime import datetime
from pathlib import Path
from typing import Any

from PIL import Image

from crypto.audit_log import AuditLog, canonical_json, sha3_256_hex, utc_now
from crypto.cvr import make_exported_cvr, prepare_exported_cvrs
from crypto.durable import unlink_fsync, write_fsync
from crypto import liboqs
from crypto.pq_sign import (
    ALGORITHM,
    encode_hex,
    generate_keypair,
    public_key_fingerprint,
    sign_bytes,
)
from crypto.sealed_audit import (
    CUSTODY_DIR_NAME,
    CUSTODY_FILE_MODE,
    commit_poll_workers,
    custody_filename,
    public_commitment_view,
)
from crypto.verify_bundle import (
    BUNDLE_FORMAT,
    BUNDLE_VERSION,
    STATE_FORMAT,
    inspect_prior_parts,
    tally_from_cvrs,
    verify_bundle,
)
from tabulator.ballot_spec import load_ballot_spec
from tabulator.clock import (
    CLOCK_SEAL_FORMAT,
    CLOCK_SEAL_NAME,
    apply_system_clock,
    clock_seal_mac,
    inspect_clock,
    load_clock_seal_key,
    local_timezone,
    parse_iso,
    plain_language_datetime,
    read_last_sealed_wall_time,
    utc_now_iso,
    wall_now,
)
from tabulator.data_dir import next_part_dir, resolve_data_dir
from tabulator.os_verify import is_live_booted_iso, read_os_verification_status
from tabulator.omr import interpret_ballot, render_overlay
from tabulator.poll_workers import PollWorkerError, validate_two_full_names
from tabulator.printer import (
    ballot_audit_line,
    closing_tally_tape,
    emit_receipt,
    opening_zero_tape,
)
from tabulator.scanner import SaneScanner, ScannerError, detect_scanner_mode

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "demo" / "sample_election.json"
DEFAULT_WORK = ROOT / "var" / "session"

STORAGE_ERROR_MESSAGE = (
    "RBO_DATA storage error: the ballot was not recorded. "
    "Check that the Election Day volume is inserted, writable, and has free space."
)

CLOCK_CONFIRM_REQUIRED = (
    "Two poll workers must confirm the date and time before polls can open."
)
CLOCK_REVIEW_REQUIRED = (
    "The computer clock looks wrong or was set backward. "
    "Two poll workers must review the date and time before opening polls."
)
CLOCK_ALREADY_CONFIRMED = (
    "The opening date and time are already confirmed. "
    "That sealed confirmation cannot be replaced."
)
TALLY_LOCKED_MESSAGE = (
    "This day's tally is locked. No more ballots can be scanned into this closed session."
)
STRAY_SEALED_NAMES = (
    "sealed_opening_poll_workers.json",
    "sealed_closing_poll_workers.json",
    "sealed_clock_review_poll_workers.json",
)


class SessionError(RuntimeError):
    """Raised when a precinct operation is requested in the wrong state."""


class StorageError(RuntimeError):
    """Raised when a durable RBO_DATA write fails and the ballot must not be accepted."""


def _load_json_file(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _verified_closed_bundle(path: Path) -> dict[str, Any] | None:
    document = _load_json_file(path)
    if document is None:
        return None
    report = verify_bundle(document)
    if not report.get("ok"):
        return None
    payload = document.get("payload") if isinstance(document.get("payload"), dict) else {}
    if payload.get("tally_locked") is not True:
        return None
    return document


def _lockfile_matches_bundle(lock_path: Path, bundle: dict[str, Any]) -> bool:
    lock = _load_json_file(lock_path)
    if lock is None:
        return False
    payload = bundle.get("payload") if isinstance(bundle.get("payload"), dict) else {}
    return (
        lock.get("election_id") == payload.get("election_id")
        and lock.get("precinct_id") == payload.get("precinct_id")
        and lock.get("payload_sha3_256") == bundle.get("payload_sha3_256")
        and lock.get("signature_hex") == bundle.get("signature_hex")
        and lock.get("public_key_fingerprint") == bundle.get("public_key_fingerprint")
    )


def disk_tally_locked(data_root: Path | None) -> bool:
    """Return True only when a verified signed closing bundle locks the tally.

    An unsigned or mismatched ``TALLY_LOCKED`` file cannot spoof lock state.
    A verified closed bundle remains locked even if the companion lockfile is
    missing or altered.
    """
    if data_root is None or not data_root.exists():
        return False
    verified: list[dict[str, Any]] = []
    for entry in sorted(data_root.iterdir()):
        if not entry.is_dir():
            continue
        for name in ("bundle.json", "precinct_bundle.json"):
            path = entry / name
            if path.is_file():
                bundle = _verified_closed_bundle(path)
                if bundle is not None:
                    verified.append(bundle)
    return bool(verified)


class PrecinctSession:
    def __init__(
        self,
        spec_path: str | Path = DEFAULT_SPEC,
        work_dir: str | Path = DEFAULT_WORK,
        data_dir: str | Path | None = None,
        require_data: bool | None = None,
        os_verification_path: str | Path | None = None,
    ) -> None:
        self.spec = load_ballot_spec(spec_path)
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._explicit_data_dir = data_dir
        self.data_root = resolve_data_dir(data_dir) if data_dir is not None else resolve_data_dir()
        self.is_sample_election = str(self.spec.get("election_id") or "").startswith("sample-")
        if require_data is not None:
            self.require_data = bool(require_data)
        else:
            env_req = os.environ.get("RBO_REQUIRE_DATA", "").strip().lower()
            if env_req in {"1", "true", "yes"}:
                self.require_data = True
            elif env_req in {"0", "false", "no"}:
                self.require_data = False
            else:
                self.require_data = not self.is_sample_election
        self.os_verification_path = Path(os_verification_path) if os_verification_path is not None else None
        self.reset()

    def _wipe_secret_key(self) -> None:
        finalizer = getattr(self, "_key_finalizer", None)
        key = getattr(self, "secret_key", None)
        try:
            if isinstance(key, bytearray):
                liboqs.wipe(key)
        finally:
            if finalizer is not None:
                finalizer.detach()
                self._key_finalizer = None
            self.secret_key = None

    def reset(self) -> None:
        self._wipe_secret_key()
        self.state = "closed"
        self.public_key: bytes | None = None
        self.secret_key: bytearray | None = None
        self.audit = AuditLog()
        self.cvr_bodies: list[dict[str, Any]] = []
        self.ballots: list[dict[str, Any]] = []
        self.zero_tape = ""
        self.closing_tape = ""
        self.zero_tape_print: dict[str, Any] | None = None
        self.closing_tape_print: dict[str, Any] | None = None
        self.bundle: dict[str, Any] | None = None
        self.opened_at: str | None = None
        self.closed_at: str | None = None
        self.part_dir: Path | None = None
        self.last_ballot_durable = False
        self.clock_confirmed = False
        self.clock_review_confirmed = False
        self.clock_adjusted = False
        self.clock_old_time: str | None = None
        self.clock_new_time: str | None = None
        self.confirmed_at: str | None = None
        self.confirmed_monotonic_ns: int | None = None
        self.opening_commitment: dict[str, Any] | None = None
        self.closing_commitment: dict[str, Any] | None = None
        self.opening_custody: dict[str, Any] | None = None
        self.closing_custody: dict[str, Any] | None = None
        self.opening_confirmation_hash: str | None = None
        self.closing_confirmation_hash: str | None = None
        self._logged_anomalies = set()
        self._overridden_anomaly_keys = set()
        self.tally_locked = disk_tally_locked(self.data_root)
        if self.tally_locked:
            self.state = "closed-exported"
        self.clock_report = inspect_clock(self.data_root)
        self._cleanup_stray_sealed_files()
        self._record_boot_clock_check()

    def _cleanup_stray_sealed_files(self) -> None:
        roots = [self.work_dir]
        if self.data_root is not None:
            roots.append(self.data_root)
        for root in roots:
            for name in STRAY_SEALED_NAMES:
                path = root / name
                if path.is_file():
                    unlink_fsync(path)

    def _record_boot_clock_check(self) -> None:
        report = self.clock_report
        self.audit.record(
            "boot_clock_check",
            {
                "wall_time": report["now"],
                "monotonic_ns": report["monotonic_ns"],
                "last_sealed_wall_time": report.get("last_sealed_wall_time"),
                "sanity_floor": report.get("sanity_floor"),
                "needs_review": report.get("needs_review"),
            },
        )
        self._log_clock_anomalies(report)
        if report.get("seal_tamper"):
            self.audit.record(
                "CLOCK_SEAL_TAMPER",
                {
                    "detail": report.get("seal_tamper"),
                    "ignored_unverified": report.get("ignored_unverified") or [],
                },
            )
        self._persist_clock_seal()

    def _anomaly_key(self, anomaly: dict[str, Any]) -> str:
        return "|".join(
            [
                str(anomaly.get("event") or ""),
                str(anomaly.get("now") or ""),
                str(anomaly.get("last_sealed_wall_time") or ""),
            ]
        )

    def _log_clock_anomalies(self, report: dict[str, Any]) -> None:
        for anomaly in report.get("anomalies") or []:
            key = self._anomaly_key(anomaly)
            if key in self._logged_anomalies:
                continue
            self.audit.record(
                str(anomaly.get("event") or "CLOCK_OUT_OF_WINDOW"),
                {
                    "detail": anomaly.get("detail"),
                    "wall_time": anomaly.get("now") or report.get("now"),
                    "last_sealed_wall_time": anomaly.get("last_sealed_wall_time"),
                    "sanity_floor": anomaly.get("sanity_floor"),
                    "sanity_ceiling": anomaly.get("sanity_ceiling"),
                },
            )
            self._logged_anomalies.add(key)

    def _refresh_clock_report(self) -> dict[str, Any]:
        report = inspect_clock(self.data_root)
        anchors = [parse_iso(self.confirmed_at), parse_iso(self.opened_at), parse_iso(self.closed_at)]
        latest_anchor = max((item for item in anchors if item is not None), default=None)
        now = wall_now()
        if latest_anchor is not None and now < latest_anchor:
            already = any(item.get("event") == "CLOCK_REGRESSION" for item in report.get("anomalies") or [])
            if not already:
                report = dict(report)
                anomalies = list(report.get("anomalies") or [])
                anomalies.append(
                    {
                        "event": "CLOCK_REGRESSION",
                        "detail": (
                            "The computer clock is earlier than the last confirmed election time. "
                            "The clock may have been set backward."
                        ),
                        "now": report.get("now"),
                        "last_sealed_wall_time": latest_anchor.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                    }
                )
                report["anomalies"] = anomalies
                report["needs_review"] = True
                report["ok"] = False
        self.clock_report = report
        if report.get("needs_review"):
            self._log_clock_anomalies(report)
            current_keys = {self._anomaly_key(item) for item in report.get("anomalies") or []}
            if self.clock_review_confirmed and not current_keys.issubset(self._overridden_anomaly_keys):
                # A new mid-day anomaly reopens the review requirement.
                self.clock_review_confirmed = False
        return report

    def _persist_clock_seal(self) -> None:
        now = utc_now_iso()
        previous = read_last_sealed_wall_time(self.data_root) if self.data_root is not None else None
        last_wall_time = now
        previous_dt = parse_iso(previous)
        now_dt = parse_iso(now)
        if previous_dt is not None and now_dt is not None and previous_dt > now_dt:
            last_wall_time = previous
        payload = {
            "format": CLOCK_SEAL_FORMAT,
            "last_wall_time": last_wall_time,
            "last_monotonic_ns": self.clock_report.get("monotonic_ns"),
            "audit_head": self.audit.head,
        }
        try:
            roots = [self.work_dir]
            if self.data_root is not None:
                roots.append(self.data_root)
            for root in roots:
                key = load_clock_seal_key(root, create=True)
                if key is None:
                    raise OSError("clock seal key is unavailable")
                sealed = dict(payload)
                sealed["mac_hex"] = clock_seal_mac(key, sealed)
                write_fsync(
                    root / CLOCK_SEAL_NAME,
                    json.dumps(sealed, indent=2, sort_keys=True) + "\n",
                    mode=0o600,
                )
        except OSError as exc:
            raise StorageError(
                "RBO_DATA storage error: the clock seal could not be saved. "
                "Check that the Election Day volume is inserted, writable, and has free space."
            ) from exc

    def _clock_needs_review(self, report: dict[str, Any] | None = None) -> bool:
        current = report if report is not None else self.clock_report
        return bool(current.get("needs_review")) and not self.clock_review_confirmed

    def _public_clock_status(self) -> dict[str, Any]:
        report = self._refresh_clock_report()
        needs_review = self._clock_needs_review(report)
        pending = (not self.clock_confirmed) or needs_review
        if self.tally_locked:
            pill = "Polls closed: today's tally is locked"
            kind = "ok"
        elif needs_review:
            pill = (
                "Clock warning: the date or time looks wrong or was set backward. "
                "Correct the clock, or have two poll workers record an override."
            )
            kind = "warn"
        elif not self.clock_confirmed:
            pill = (
                "Clock check needed: two poll workers must confirm the date and time "
                "before scanning is allowed."
            )
            kind = "warn"
        elif self.state == "open":
            pill = "Clock confirmed: ready to scan ballots"
            kind = "ok"
        else:
            pill = "Clock confirmed: ready to open polls"
            kind = "ok"
        return {
            "wall_time": report["now"],
            "wall_time_plain": report["now_plain"],
            "wall_time_local": report.get("now_local"),
            "timezone": report.get("timezone"),
            "confirmed": self.clock_confirmed,
            "review_confirmed": self.clock_review_confirmed,
            "adjusted": self.clock_adjusted,
            "old_wall_time": self.clock_old_time,
            "new_wall_time": self.clock_new_time,
            "needs_review": needs_review,
            "pending": pending,
            "anomalies": report.get("anomalies") or [],
            "pill": pill,
            "pill_kind": kind,
            "opening_confirmation_hash": self.opening_confirmation_hash,
            "closing_confirmation_hash": self.closing_confirmation_hash,
            "tally_locked": self.tally_locked,
        }

    def confirm_opening_clock(
        self,
        worker_1: str,
        worker_2: str,
        *,
        acknowledge_anomaly: bool = False,
    ) -> dict[str, Any]:
        if self.tally_locked or disk_tally_locked(self.data_root):
            raise SessionError(TALLY_LOCKED_MESSAGE)
        if self.state == "open":
            raise SessionError("precinct is already open")
        if self.clock_confirmed or self.opening_commitment is not None:
            raise SessionError(CLOCK_ALREADY_CONFIRMED)
        try:
            first, second = validate_two_full_names(worker_1, worker_2)
        except PollWorkerError as exc:
            raise SessionError(str(exc)) from exc
        report = self._refresh_clock_report()
        if report.get("needs_review") and not acknowledge_anomaly:
            raise SessionError(
                "The computer clock still looks wrong. Correct the date and time, "
                "or have two poll workers record an explicit override."
            )
        confirmed_at = utc_now()
        extra = {
            "confirmed_at": confirmed_at,
            "confirmed_at_plain": plain_language_datetime(confirmed_at),
            "adjusted": self.clock_adjusted,
            "old_wall_time": self.clock_old_time,
            "new_wall_time": self.clock_new_time or confirmed_at,
            "reviewed_anomaly": bool(report.get("needs_review")),
            "override_acknowledged": bool(acknowledge_anomaly and report.get("needs_review")),
        }
        public, custody = commit_poll_workers("opening", first, second, extra)
        previous = {
            "opening_commitment": self.opening_commitment,
            "opening_custody": self.opening_custody,
            "opening_confirmation_hash": self.opening_confirmation_hash,
            "clock_confirmed": self.clock_confirmed,
            "clock_review_confirmed": self.clock_review_confirmed,
            "overridden": set(self._overridden_anomaly_keys),
            "confirmed_at": self.confirmed_at,
            "confirmed_monotonic_ns": self.confirmed_monotonic_ns,
            "audit_records": self.audit.records,
        }
        try:
            self._write_custody_record("opening", custody)
            self._persist_clock_seal()
        except StorageError:
            self.opening_commitment = previous["opening_commitment"]
            self.opening_custody = previous["opening_custody"]
            self.opening_confirmation_hash = previous["opening_confirmation_hash"]
            self.clock_confirmed = previous["clock_confirmed"]
            self.clock_review_confirmed = previous["clock_review_confirmed"]
            self._overridden_anomaly_keys = set(previous["overridden"])
            self.confirmed_at = previous["confirmed_at"]
            self.confirmed_monotonic_ns = previous["confirmed_monotonic_ns"]
            self.audit._records = [dict(record) for record in previous["audit_records"]]
            raise
        self.opening_commitment = public
        self.opening_custody = custody
        self.opening_confirmation_hash = public["commitment_sha3_256"]
        self.clock_confirmed = True
        self.clock_review_confirmed = (not report.get("needs_review")) or bool(acknowledge_anomaly)
        if self.clock_review_confirmed and report.get("needs_review"):
            self._overridden_anomaly_keys = {
                self._anomaly_key(item) for item in report.get("anomalies") or []
            }
        self.confirmed_at = confirmed_at
        self.confirmed_monotonic_ns = report.get("monotonic_ns")
        if report.get("needs_review") and acknowledge_anomaly:
            self.audit.record(
                "clock_review_confirmed",
                {
                    "confirmed_at": confirmed_at,
                    "commitment_sha3_256": self.opening_confirmation_hash,
                    "worker_count": 2,
                    "override": True,
                },
            )
        self.audit.record(
            "clock_confirmed",
            {
                "confirmed_at": confirmed_at,
                "confirmed_at_plain": extra["confirmed_at_plain"],
                "adjusted": self.clock_adjusted,
                "old_wall_time": self.clock_old_time,
                "new_wall_time": extra["new_wall_time"],
                "commitment_sha3_256": self.opening_confirmation_hash,
                "worker_count": 2,
            },
        )
        return self.snapshot()

    def acknowledge_clock_override(self, worker_1: str, worker_2: str) -> dict[str, Any]:
        if self.tally_locked:
            raise SessionError(TALLY_LOCKED_MESSAGE)
        try:
            first, second = validate_two_full_names(worker_1, worker_2)
        except PollWorkerError as exc:
            raise SessionError(str(exc)) from exc
        report = self._refresh_clock_report()
        if not report.get("needs_review"):
            raise SessionError("the clock does not currently need an override")
        confirmed_at = utc_now()
        public, custody = commit_poll_workers(
            "clock_review",
            first,
            second,
            {
                "confirmed_at": confirmed_at,
                "anomalies": report.get("anomalies") or [],
            },
        )
        previous_review = self.clock_review_confirmed
        previous_keys = set(self._overridden_anomaly_keys)
        previous_audit = self.audit.records
        try:
            self._write_custody_record("clock_review", custody)
            self._persist_clock_seal()
        except StorageError:
            self.clock_review_confirmed = previous_review
            self._overridden_anomaly_keys = previous_keys
            self.audit._records = [dict(record) for record in previous_audit]
            raise
        self.clock_review_confirmed = True
        self._overridden_anomaly_keys = {
            self._anomaly_key(item) for item in report.get("anomalies") or []
        }
        self.audit.record(
            "clock_review_confirmed",
            {
                "confirmed_at": confirmed_at,
                "commitment_sha3_256": public["commitment_sha3_256"],
                "worker_count": 2,
                "override": True,
            },
        )
        return self.snapshot()

    def adjust_clock(
        self,
        *,
        year: int,
        month: int,
        day: int,
        hour: int,
        minute: int,
    ) -> dict[str, Any]:
        if self.tally_locked or disk_tally_locked(self.data_root):
            self.tally_locked = True
            raise SessionError(TALLY_LOCKED_MESSAGE)
        if self.clock_confirmed:
            raise SessionError("the date and time are already confirmed")
        if self.state == "open":
            raise SessionError("cannot change the clock after polls are open")
        try:
            target = datetime(
                int(year),
                int(month),
                int(day),
                int(hour),
                int(minute),
                tzinfo=local_timezone(),
            )
        except ValueError as exc:
            raise SessionError("that date or time is not valid") from exc
        old_time = utc_now()
        try:
            result = apply_system_clock(target)
        except RuntimeError as exc:
            raise SessionError(str(exc)) from exc
        new_time = utc_now()
        self.clock_adjusted = True
        self.clock_old_time = old_time
        self.clock_new_time = new_time
        self.clock_review_confirmed = False
        report = inspect_clock(self.data_root)
        self.clock_report = report
        self.audit.record(
            "clock_adjusted",
            {
                "old_wall_time": old_time,
                "new_wall_time": new_time,
                "requested_wall_time": target.astimezone().isoformat(),
                "system_clock_set": bool(result.get("system_clock_set")),
                "hardware_clock_synced": bool(result.get("hardware_clock_synced")),
            },
        )
        self._log_clock_anomalies(report)
        if not report.get("needs_review"):
            self.clock_review_confirmed = True
        self._persist_clock_seal()
        return self.snapshot()

    def _custody_roots(self) -> list[Path]:
        roots = [self.work_dir]
        if self.part_dir is not None:
            roots.append(self.part_dir)
        elif self.data_root is not None:
            roots.append(self.data_root)
        return roots

    def _write_custody_record(self, kind: str, custody: dict[str, Any]) -> None:
        text = json.dumps(custody, indent=2, sort_keys=True) + "\n"
        name = custody_filename(kind)
        try:
            for root in self._custody_roots():
                directory = root / CUSTODY_DIR_NAME
                directory.mkdir(parents=True, exist_ok=True)
                os.chmod(directory, stat.S_IRWXU)
                write_fsync(directory / name, text, mode=CUSTODY_FILE_MODE)
            self._cleanup_stray_sealed_files()
        except OSError as exc:
            raise StorageError(
                "RBO_DATA storage error: the custody poll-worker record could not be saved. "
                "Check that the Election Day volume is inserted, writable, and has free space."
            ) from exc

    def _guard_clock_before_open(self) -> None:
        report = self._refresh_clock_report()
        confirmed = parse_iso(self.confirmed_at)
        now = wall_now()
        if confirmed is not None and now < confirmed:
            self.audit.record(
                "CLOCK_REGRESSION",
                {
                    "detail": "The computer clock moved backward after the opening confirmation.",
                    "wall_time": utc_now_iso(),
                    "confirmed_at": self.confirmed_at,
                },
            )
            self.clock_review_confirmed = False
            raise SessionError(
                "The computer clock moved backward after the date and time were confirmed. "
                "Two poll workers must review the clock before polls can open."
            )
        if self._clock_needs_review(report):
            raise SessionError(CLOCK_REVIEW_REQUIRED)

    def open_precinct(self) -> dict[str, Any]:
        if self.tally_locked or disk_tally_locked(self.data_root):
            self.tally_locked = True
            self.state = "closed-exported"
            raise SessionError(TALLY_LOCKED_MESSAGE)
        if self.state == "open":
            raise SessionError("precinct is already open")
        if not self.clock_confirmed or self.opening_commitment is None:
            raise SessionError(CLOCK_CONFIRM_REQUIRED)
        self._guard_clock_before_open()
        os_ver = read_os_verification_status(
            self.os_verification_path,
            require_verified=is_live_booted_iso(),
        )
        if not os_ver.get("ok"):
            raise SessionError("OS SquashFS hash verification failed; refusing to open precinct")
        if self.data_root is None and self._explicit_data_dir is None:
            self.data_root = resolve_data_dir()
        if self.require_data and self.data_root is None:
            raise StorageError(
                "RBO_DATA persistent storage is required before opening polls. "
                "Boot from the single Republic Ballot OS USB drive that also holds RBO_DATA."
            )
        if disk_tally_locked(self.data_root):
            self.tally_locked = True
            raise SessionError(TALLY_LOCKED_MESSAGE)
        saved = {
            "clock_confirmed": self.clock_confirmed,
            "clock_review_confirmed": self.clock_review_confirmed,
            "clock_adjusted": self.clock_adjusted,
            "clock_old_time": self.clock_old_time,
            "clock_new_time": self.clock_new_time,
            "confirmed_at": self.confirmed_at,
            "confirmed_monotonic_ns": self.confirmed_monotonic_ns,
            "opening_commitment": self.opening_commitment,
            "opening_custody": self.opening_custody,
            "opening_confirmation_hash": self.opening_confirmation_hash,
            "audit_records": self.audit.records,
            "logged_anomalies": set(self._logged_anomalies),
        }
        self._wipe_secret_key()
        self.state = "closed"
        self.public_key = None
        self.secret_key = None
        self.audit = AuditLog()
        self.audit._records = [dict(record) for record in saved["audit_records"]]
        self.cvr_bodies = []
        self.ballots = []
        self.zero_tape = ""
        self.closing_tape = ""
        self.zero_tape_print = None
        self.closing_tape_print = None
        self.bundle = None
        self.opened_at = None
        self.closed_at = None
        self.part_dir = None
        self.last_ballot_durable = False
        self.closing_commitment = None
        self.closing_custody = None
        self.closing_confirmation_hash = None
        self.clock_confirmed = saved["clock_confirmed"]
        self.clock_review_confirmed = saved["clock_review_confirmed"]
        self.clock_adjusted = saved["clock_adjusted"]
        self.clock_old_time = saved["clock_old_time"]
        self.clock_new_time = saved["clock_new_time"]
        self.confirmed_at = saved["confirmed_at"]
        self.confirmed_monotonic_ns = saved["confirmed_monotonic_ns"]
        self.opening_commitment = saved["opening_commitment"]
        self.opening_custody = saved["opening_custody"]
        self.opening_confirmation_hash = saved["opening_confirmation_hash"]
        self._logged_anomalies = set(saved["logged_anomalies"])
        self.tally_locked = False
        self.public_key, self.secret_key = generate_keypair(mutable=True)
        self._key_finalizer = weakref.finalize(self, liboqs.wipe, self.secret_key)
        self.opened_at = utc_now()
        self.state = "open"
        fingerprint = public_key_fingerprint(self.public_key)
        self.audit.record(
            "precinct_open",
            {
                "election_id": self.spec["election_id"],
                "precinct_id": self.spec["precinct_id"],
                "public_key_fingerprint": fingerprint,
                "opened_at": self.opened_at,
                "confirmed_at": self.confirmed_at,
                "opening_confirmation_hash": self.opening_confirmation_hash,
                "clock_adjusted": self.clock_adjusted,
                "old_wall_time": self.clock_old_time,
                "new_wall_time": self.clock_new_time,
            },
        )
        self.zero_tape = opening_zero_tape(
            self.spec,
            fingerprint,
            self.audit.head,
            os_verification=os_ver,
            validated_at=self.confirmed_at,
            validated_at_plain=plain_language_datetime(self.confirmed_at),
            opening_confirmation_hash=self.opening_confirmation_hash,
        )
        receipt = emit_receipt(self.zero_tape, self.work_dir / "zero_tape.txt")
        self.zero_tape_print = {
            "printed": bool(receipt.get("printed")),
            "detail": str(receipt.get("detail") or ""),
            "destination": receipt.get("destination"),
        }
        self.audit.record(
            "zero_tape_printed",
            {
                "public_key_fingerprint": fingerprint,
                "printed": self.zero_tape_print["printed"],
                "detail": self.zero_tape_print["detail"],
            },
        )
        if self.data_root is not None:
            self.part_dir = next_part_dir(self.data_root)
            try:
                write_fsync(self.part_dir / "zero_tape.txt", self.zero_tape)
                if self.opening_custody is not None:
                    self._write_custody_record("opening", self.opening_custody)
                self._write_running_state(self.cvr_bodies)
            except OSError as exc:
                self.audit.record("storage_error", {"detail": str(exc)})
                self.reset()
                raise StorageError(
                    "RBO_DATA storage error: the precinct could not be opened. "
                    "Check that the Election Day volume is inserted, writable, and has free space."
                ) from exc
        self._persist_clock_seal()
        return self.snapshot()

    def scan_ballot(self) -> dict[str, Any]:
        if self.tally_locked or self.state == "closed-exported" or disk_tally_locked(self.data_root):
            raise SessionError(TALLY_LOCKED_MESSAGE)
        if self.state != "open":
            raise SessionError("open the precinct before scanning ballots")
        if not self.clock_confirmed:
            raise SessionError(CLOCK_CONFIRM_REQUIRED)
        if self._clock_needs_review(self._refresh_clock_report()):
            raise SessionError(CLOCK_REVIEW_REQUIRED)
        ballot_id = f"B-{len(self.ballots) + 1:04d}"
        image_path = self.work_dir / f"{ballot_id}.png"
        try:
            scan_info = SaneScanner().scan(image_path)
        except ScannerError as exc:
            self.audit.record("hardware_error", {"detail": str(exc)})
            raise

        image = Image.open(image_path)
        interpretation = interpret_ballot(image, self.spec)
        overlay = render_overlay(image, interpretation)
        overlay_path = self.work_dir / f"{ballot_id}-overlay.png"
        overlay.save(overlay_path, format="PNG")

        image_hash = sha3_256_hex(image_path.read_bytes())
        cvr_body = {
            "ballot_id": ballot_id,
            "image_sha3_256": image_hash,
            "ballot_status": interpretation["ballot_status"],
            "needs_adjudication": interpretation["needs_adjudication"],
            "contests": interpretation["contests"],
            "scan": scan_info,
        }
        exported_preview = make_exported_cvr(cvr_body)
        candidate_bodies = [*self.cvr_bodies, cvr_body]
        durable = False
        if self.part_dir is not None:
            try:
                self._write_running_state(candidate_bodies)
            except OSError as exc:
                self.audit.record("storage_error", {"detail": str(exc)})
                raise StorageError(STORAGE_ERROR_MESSAGE) from exc
            durable = True

        self.cvr_bodies.append(cvr_body)
        ballot = {
            "ballot_id": ballot_id,
            "image_path": str(image_path),
            "overlay_path": str(overlay_path),
            "image_sha3_256": image_hash,
            "interpretation": interpretation,
            "cvr": exported_preview,
            "audit_line": ballot_audit_line(ballot_id, interpretation, exported_preview["hash"]),
            "durable": durable,
            "accept_message": (
                "ACCEPTED — Ballot recorded on RBO_DATA" if durable else "ACCEPTED"
            ),
        }
        self.ballots.append(ballot)
        self.last_ballot_durable = durable
        emit_receipt(
            "\n".join(item["audit_line"] for item in self.ballots) + "\n",
            self.work_dir / "batch_audit.txt",
        )
        self._persist_clock_seal()
        return ballot

    def tally(self) -> dict[str, Any]:
        records = [{"cvr": body} for body in self.cvr_bodies]
        return tally_from_cvrs(records, self.spec["contests"])

    def close_precinct(self, worker_1: str, worker_2: str) -> dict[str, Any]:
        if self.tally_locked or self.state == "closed-exported":
            raise SessionError(TALLY_LOCKED_MESSAGE)
        if self.state != "open":
            raise SessionError("precinct is not open")
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        try:
            first, second = validate_two_full_names(worker_1, worker_2)
        except PollWorkerError as exc:
            raise SessionError(str(exc)) from exc
        closed_at = utc_now()
        closing_public, closing_custody = commit_poll_workers(
            "closing",
            first,
            second,
            {
                "closed_at": closed_at,
                "closed_at_plain": plain_language_datetime(closed_at),
                "opened_at": self.opened_at,
                "opening_confirmation_hash": self.opening_confirmation_hash,
            },
        )
        exported_cvrs = prepare_exported_cvrs(self.cvr_bodies)
        tally = tally_from_cvrs(exported_cvrs, self.spec["contests"])
        close_audit = AuditLog()
        close_audit._records = [dict(record) for record in self.audit.records]
        close_audit.record(
            "closing_signoff",
            {
                "closed_at": closed_at,
                "commitment_sha3_256": closing_public["commitment_sha3_256"],
                "worker_count": 2,
                "opening_confirmation_hash": self.opening_confirmation_hash,
            },
        )
        close_audit.record(
            "precinct_close",
            {
                "closed_at": closed_at,
                "ballots_cast": tally["ballots_cast"],
                "opening_confirmation_hash": self.opening_confirmation_hash,
                "closing_confirmation_hash": closing_public["commitment_sha3_256"],
                "tally_locked": True,
            },
        )
        payload = {
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": closed_at,
            "confirmed_at": self.confirmed_at,
            "contests": self._contest_payload(),
            "audit_log": close_audit.records,
            "cvrs": exported_cvrs,
            "os_verification": read_os_verification_status(
                self.os_verification_path,
                require_verified=is_live_booted_iso(),
            ),
            "tally": tally,
            "opening_confirmation_hash": self.opening_confirmation_hash,
            "closing_confirmation_hash": closing_public["commitment_sha3_256"],
            "poll_worker_commitments": {
                "opening": self.opening_commitment,
                "closing": closing_public,
            },
            "tally_locked": True,
        }
        bundle = self._sign_document(BUNDLE_FORMAT, payload)
        signature = bytes.fromhex(bundle["signature_hex"])
        fingerprint = public_key_fingerprint(self.public_key)
        signature_fp = hashlib.sha3_256(signature).hexdigest()
        closing_tape = closing_tally_tape(
            self.spec,
            tally,
            fingerprint,
            close_audit.head,
            signature_fp,
            opened_at=self.confirmed_at or self.opened_at,
            closed_at=closed_at,
            opened_at_plain=plain_language_datetime(self.confirmed_at or self.opened_at),
            closed_at_plain=plain_language_datetime(closed_at),
            opening_confirmation_hash=self.opening_confirmation_hash,
            closing_confirmation_hash=closing_public["commitment_sha3_256"],
            root_hash=bundle["payload_sha3_256"],
        )
        bundle_text = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
        lock_text = (
            json.dumps(
                {
                    "format": "republic-ballot-os-tally-lock",
                    "locked_at": closed_at,
                    "election_id": self.spec["election_id"],
                    "precinct_id": self.spec["precinct_id"],
                    "payload_sha3_256": bundle["payload_sha3_256"],
                    "signature_hex": bundle["signature_hex"],
                    "public_key_fingerprint": bundle["public_key_fingerprint"],
                    "closing_confirmation_hash": closing_public["commitment_sha3_256"],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        try:
            write_fsync(self.work_dir / "precinct_bundle.json", bundle_text)
            closing_receipt = emit_receipt(closing_tape, self.work_dir / "closing_tape.txt")
            self.closing_tape_print = {
                "printed": bool(closing_receipt.get("printed")),
                "detail": str(closing_receipt.get("detail") or ""),
                "destination": closing_receipt.get("destination"),
            }
            self._write_custody_record("closing", closing_custody)
            write_fsync(self.work_dir / "TALLY_LOCKED", lock_text)
            if self.part_dir is not None:
                write_fsync(self.part_dir / "bundle.json", bundle_text)
                write_fsync(self.part_dir / "closing_tape.txt", closing_tape)
                write_fsync(self.part_dir / "TALLY_LOCKED", lock_text)
                unlink_fsync(self.part_dir / "state.json")
            if self.data_root is not None:
                write_fsync(self.data_root / "TALLY_LOCKED", lock_text)
        except OSError as exc:
            self.audit.record("storage_error", {"detail": str(exc)})
            raise StorageError(
                "RBO_DATA storage error: the precinct could not be closed. "
                "Check that the Election Day volume is inserted, writable, and has free space."
            ) from exc
        self.closed_at = closed_at
        self.closing_commitment = closing_public
        self.closing_custody = closing_custody
        self.closing_confirmation_hash = closing_public["commitment_sha3_256"]
        self.audit = close_audit
        self.bundle = bundle
        self.closing_tape = closing_tape
        self.state = "closed-exported"
        self.tally_locked = True
        self._wipe_secret_key()
        self._persist_clock_seal()
        return self.snapshot()

    def export_bundle(self) -> dict[str, Any]:
        if self.bundle is None:
            raise SessionError("close the precinct before exporting a signed bundle")
        return self.bundle

    def verify_exported_bundle(self, bundle: dict[str, Any] | None = None) -> dict[str, Any]:
        target = bundle if bundle is not None else self.bundle
        if target is None:
            raise SessionError("no bundle available to verify")
        if target.get("format") == BUNDLE_FORMAT or "payload" in target:
            return verify_bundle(target)
        return verify_bundle(target)

    def record_usb_event(self, record: dict[str, Any]) -> dict[str, Any] | None:
        if self.state != "open":
            return None
        event = str(record.get("event") or "")
        if event not in {"unauthorized_usb_blocked", "unauthorized_usb_alert_dismissed"}:
            return None
        usb_hash = record.get("hash")
        if usb_hash:
            for existing in self.audit.records:
                if (existing.get("payload") or {}).get("usb_audit_hash") == usb_hash:
                    return None
        payload = dict(record.get("payload") or {})
        payload["usb_audit_hash"] = usb_hash
        payload["usb_audit_recorded_at"] = record.get("recorded_at")
        recorded = self.audit.record(event, payload)
        self._persist_clock_seal()
        return recorded

    def reprint_tape(self, which: str = "zero") -> dict[str, Any]:
        if which == "closing":
            text = self.closing_tape
            name = "closing_tape.txt"
        else:
            text = self.zero_tape
            name = "zero_tape.txt"
        if not text:
            raise SessionError("no tape is available to reprint yet")
        receipt = emit_receipt(text, self.work_dir / name)
        result = {
            "printed": bool(receipt.get("printed")),
            "detail": str(receipt.get("detail") or ""),
            "destination": receipt.get("destination"),
        }
        if which == "closing":
            self.closing_tape_print = result
        else:
            self.zero_tape_print = result
        self.audit.record("tape_reprint", {"tape": which, **result})
        return result

    def snapshot(self) -> dict[str, Any]:
        fingerprint = public_key_fingerprint(self.public_key) if self.public_key else None
        recovery = self._prior_parts_status()
        clock = self._public_clock_status()
        locked = self.tally_locked or disk_tally_locked(self.data_root)
        return {
            "state": "closed-exported" if locked and self.state != "open" else self.state,
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
            "confirmed_at": self.confirmed_at,
            "ballots_cast": len(self.ballots),
            "public_key_fingerprint": fingerprint,
            "audit_head": self.audit.head,
            "tally": self.tally(),
            "zero_tape": self.zero_tape,
            "closing_tape": self.closing_tape,
            "zero_tape_print": self.zero_tape_print,
            "closing_tape_print": self.closing_tape_print,
            "scanner_mode": detect_scanner_mode(),
            "has_bundle": self.bundle is not None,
            "data_dir": str(self.data_root) if self.data_root else None,
            "part_dir": str(self.part_dir) if self.part_dir else None,
            "rbo_data_active": self.data_root is not None,
            "require_rbo_data": self.require_data,
            "is_sample_election": self.is_sample_election,
            "storage_mode": "persistent" if self.data_root is not None else "ram-only",
            "os_verification": read_os_verification_status(
                self.os_verification_path,
                require_verified=is_live_booted_iso(),
            ),
            "last_ballot_durable": self.last_ballot_durable,
            "prior_parts_recovered": recovery["prior_parts_recovered"],
            "prior_parts_ok": recovery["prior_parts_ok"],
            "prior_parts_inspected": recovery["prior_parts_inspected"],
            "clock": clock,
            "tally_locked": locked,
            "opening_confirmation_hash": self.opening_confirmation_hash,
            "closing_confirmation_hash": self.closing_confirmation_hash,
            "sealed_opening": public_commitment_view(self.opening_commitment),
            "sealed_closing": public_commitment_view(self.closing_commitment),
        }

    def _prior_parts_status(self) -> dict[str, Any]:
        if self.data_root is None:
            return {
                "prior_parts_recovered": 0,
                "prior_parts_ok": True,
                "prior_parts_inspected": 0,
            }
        return inspect_prior_parts(self.data_root, exclude=self.part_dir)

    def _write_running_state(self, cvr_bodies: list[dict[str, Any]]) -> Path:
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        if self.part_dir is None:
            raise SessionError("no Election Day data directory is configured")
        shuffled = prepare_exported_cvrs(cvr_bodies)
        fingerprint = public_key_fingerprint(self.public_key)
        payload = {
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "contests": self._contest_payload(),
            "cvrs": shuffled,
            "tally": tally_from_cvrs(shuffled, self.spec["contests"]),
            "public_key_fingerprint": fingerprint,
        }
        snapshot = self._sign_document(STATE_FORMAT, payload)
        path = self.part_dir / "state.json"
        text = json.dumps(snapshot, indent=2, sort_keys=True) + "\n"
        write_fsync(path, text)
        return path

    def _sign_document(self, fmt: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        payload_bytes = canonical_json(payload)
        signature = sign_bytes(self.secret_key, payload_bytes)
        fingerprint = public_key_fingerprint(self.public_key)
        return {
            "format": fmt,
            "version": BUNDLE_VERSION,
            "algorithm": ALGORITHM,
            "hash": "SHA3-256",
            "public_key_hex": encode_hex(self.public_key),
            "public_key_fingerprint": fingerprint,
            "payload": payload,
            "payload_sha3_256": sha3_256_hex(payload_bytes),
            "signature_hex": encode_hex(signature),
        }

    def _contest_payload(self) -> list[dict[str, Any]]:
        return [
            {
                "id": contest["id"],
                "title": contest["title"],
                "vote_for": contest.get("vote_for", 1),
                "candidates": [
                    {"id": candidate["id"], "name": candidate["name"]}
                    for candidate in contest["candidates"]
                ],
            }
            for contest in self.spec["contests"]
        ]
