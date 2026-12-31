"""In-memory precinct session: open, scan, tally, close, and export."""

from __future__ import annotations

import hashlib
import json
import os
import weakref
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
from crypto.verify_bundle import (
    BUNDLE_FORMAT,
    BUNDLE_VERSION,
    STATE_FORMAT,
    inspect_prior_parts,
    tally_from_cvrs,
    verify_bundle,
)
from tabulator.ballot_spec import load_ballot_spec
from tabulator.data_dir import next_part_dir, resolve_data_dir
from tabulator.os_verify import is_live_booted_iso, read_os_verification_status
from tabulator.omr import interpret_ballot, render_overlay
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


class SessionError(RuntimeError):
    """Raised when a precinct operation is requested in the wrong state."""


class StorageError(RuntimeError):
    """Raised when a durable RBO_DATA write fails and the ballot must not be accepted."""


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
        self.is_sample_election = str(self.spec.get('election_id') or '').startswith('sample-')
        if require_data is not None:
            self.require_data = bool(require_data)
        else:
            env_req = os.environ.get('RBO_REQUIRE_DATA', '').strip().lower()
            if env_req in {'1', 'true', 'yes'}:
                self.require_data = True
            elif env_req in {'0', 'false', 'no'}:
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

    def open_precinct(self) -> dict[str, Any]:
        if self.state == "open":
            raise SessionError("precinct is already open")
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
        self.reset()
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
            },
        )
        self.zero_tape = opening_zero_tape(self.spec, fingerprint, self.audit.head, os_verification=os_ver)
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
                # Empty signed snapshot so an opened-and-unvoted part still
                # has a verifiable record after a power cut.
                self._write_running_state(self.cvr_bodies)
            except OSError as exc:
                self.audit.record("storage_error", {"detail": str(exc)})
                self.reset()
                raise StorageError(
                    "RBO_DATA storage error: the precinct could not be opened. "
                    "Check that the Election Day volume is inserted, writable, and has free space."
                ) from exc
        return self.snapshot()

    def scan_ballot(self) -> dict[str, Any]:
        if self.state != "open":
            raise SessionError("open the precinct before scanning ballots")
        ballot_id = f"B-{len(self.ballots) + 1:04d}"
        image_path = self.work_dir / f"{ballot_id}.png"
        try:
            # Production scanning is physical-only. A missing SANE device fails closed.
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
        # Sequential ballot_id stays in the live kiosk session only. Exported
        # CVRs omit scan order, timestamps, and hash-chain links.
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

        # Fail-closed: commit RAM and UI acceptance only after the durable write.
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
        return ballot

    def tally(self) -> dict[str, Any]:
        records = [{"cvr": body} for body in self.cvr_bodies]
        return tally_from_cvrs(records, self.spec["contests"])

    def close_precinct(self) -> dict[str, Any]:
        if self.state != "open":
            raise SessionError("precinct is not open")
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        closed_at = utc_now()
        exported_cvrs = prepare_exported_cvrs(self.cvr_bodies)
        tally = tally_from_cvrs(exported_cvrs, self.spec["contests"])
        close_audit = AuditLog()
        close_audit._records = [dict(record) for record in self.audit.records]
        close_audit.record(
            "precinct_close",
            {
                "closed_at": closed_at,
                "ballots_cast": tally["ballots_cast"],
            },
        )
        payload = {
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": closed_at,
            "contests": self._contest_payload(),
            "audit_log": close_audit.records,
            "cvrs": exported_cvrs,
            "os_verification": read_os_verification_status(
                self.os_verification_path,
                require_verified=is_live_booted_iso(),
            ),
            "tally": tally,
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
        )
        bundle_text = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
        try:
            write_fsync(self.work_dir / "precinct_bundle.json", bundle_text)
            closing_receipt = emit_receipt(closing_tape, self.work_dir / "closing_tape.txt")
            self.closing_tape_print = {
                "printed": bool(closing_receipt.get("printed")),
                "detail": str(closing_receipt.get("detail") or ""),
                "destination": closing_receipt.get("destination"),
            }
            if self.part_dir is not None:
                write_fsync(self.part_dir / "bundle.json", bundle_text)
                write_fsync(self.part_dir / "closing_tape.txt", closing_tape)
                unlink_fsync(self.part_dir / "state.json")
        except OSError as exc:
            self.audit.record("storage_error", {"detail": str(exc)})
            raise StorageError(
                "RBO_DATA storage error: the precinct could not be closed. "
                "Check that the Election Day volume is inserted, writable, and has free space."
            ) from exc
        self.closed_at = closed_at
        self.audit = close_audit
        self.bundle = bundle
        self.closing_tape = closing_tape
        self.state = "closed-exported"
        # The final bundle is signed and stored; no further signing is needed.
        self._wipe_secret_key()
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
        """Append a USB insertion or dismissal event while the precinct is open."""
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
        return self.audit.record(event, payload)

    def reprint_tape(self, which: str = "zero") -> dict[str, Any]:
        """Send the opening zero tape or closing tape to the printer again."""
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
        return {
            "state": self.state,
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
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
