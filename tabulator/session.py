"""In-memory precinct session: open, scan, tally, close, and export."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from PIL import Image

from crypto.audit_log import AuditLog, canonical_json, sha3_256_hex, utc_now
from crypto.cvr import make_exported_cvr, prepare_exported_cvrs
from crypto.durable import write_fsync
from crypto.pq_sign import (
    ALGORITHM,
    encode_hex,
    generate_keypair,
    public_key_fingerprint,
    sign_bytes,
)
from crypto.verify_bundle import (
    BATCH_FORMAT,
    BUNDLE_FORMAT,
    BUNDLE_VERSION,
    tally_from_cvrs,
    verify_bundle,
)
from tabulator.ballot_spec import load_ballot_spec
from tabulator.data_dir import batch_size, next_part_dir, resolve_data_dir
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


class SessionError(RuntimeError):
    """Raised when a precinct operation is requested in the wrong state."""


class PrecinctSession:
    def __init__(
        self,
        spec_path: str | Path = DEFAULT_SPEC,
        work_dir: str | Path = DEFAULT_WORK,
        data_dir: str | Path | None = None,
    ) -> None:
        self.spec = load_ballot_spec(spec_path)
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.data_root = resolve_data_dir(data_dir) if data_dir is not None else resolve_data_dir()
        self.reset()

    def reset(self) -> None:
        self.state = "closed"
        self.public_key: bytes | None = None
        self.secret_key: bytes | None = None
        self.audit = AuditLog()
        self.cvr_bodies: list[dict[str, Any]] = []
        self.pending_batch: list[dict[str, Any]] = []
        self.ballots: list[dict[str, Any]] = []
        self.zero_tape = ""
        self.closing_tape = ""
        self.bundle: dict[str, Any] | None = None
        self.opened_at: str | None = None
        self.closed_at: str | None = None
        self.part_dir: Path | None = None
        self.batch_number = 0
        self.checkpoint_paths: list[Path] = []

    def open_precinct(self) -> dict[str, Any]:
        if self.state == "open":
            raise SessionError("precinct is already open")
        self.reset()
        self.public_key, self.secret_key = generate_keypair()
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
        self.zero_tape = opening_zero_tape(self.spec, fingerprint, self.audit.head)
        emit_receipt(self.zero_tape, self.work_dir / "zero_tape.txt")
        self.audit.record(
            "zero_tape_printed",
            {"public_key_fingerprint": fingerprint},
        )
        if self.data_root is not None:
            self.part_dir = next_part_dir(self.data_root)
            write_fsync(self.part_dir / "zero_tape.txt", self.zero_tape)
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
        self.cvr_bodies.append(cvr_body)
        self.pending_batch.append(cvr_body)

        ballot = {
            "ballot_id": ballot_id,
            "image_path": str(image_path),
            "overlay_path": str(overlay_path),
            "image_sha3_256": image_hash,
            "interpretation": interpretation,
            "cvr": exported_preview,
            "audit_line": ballot_audit_line(ballot_id, interpretation, exported_preview["hash"]),
        }
        self.ballots.append(ballot)
        emit_receipt(
            "\n".join(item["audit_line"] for item in self.ballots) + "\n",
            self.work_dir / "batch_audit.txt",
        )
        if self.part_dir is not None and len(self.pending_batch) >= batch_size():
            self._write_batch_checkpoint()
        return ballot

    def tally(self) -> dict[str, Any]:
        records = [{"cvr": body} for body in self.cvr_bodies]
        return tally_from_cvrs(records, self.spec["contests"])

    def close_precinct(self) -> dict[str, Any]:
        if self.state != "open":
            raise SessionError("precinct is not open")
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        if self.part_dir is not None and self.pending_batch:
            self._write_batch_checkpoint()
        self.closed_at = utc_now()
        exported_cvrs = prepare_exported_cvrs(self.cvr_bodies)
        tally = tally_from_cvrs(exported_cvrs, self.spec["contests"])
        self.audit.record(
            "precinct_close",
            {
                "closed_at": self.closed_at,
                "ballots_cast": tally["ballots_cast"],
                "batches_written": self.batch_number,
            },
        )
        payload = {
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
            "contests": self._contest_payload(),
            "audit_log": self.audit.records,
            "cvrs": exported_cvrs,
            "tally": tally,
        }
        self.bundle = self._sign_document(BUNDLE_FORMAT, payload)
        signature = bytes.fromhex(self.bundle["signature_hex"])
        fingerprint = public_key_fingerprint(self.public_key)
        signature_fp = hashlib.sha3_256(signature).hexdigest()
        self.closing_tape = closing_tally_tape(
            self.spec,
            tally,
            fingerprint,
            self.audit.head,
            signature_fp,
        )
        emit_receipt(self.closing_tape, self.work_dir / "closing_tape.txt")
        bundle_text = json.dumps(self.bundle, indent=2, sort_keys=True) + "\n"
        write_fsync(self.work_dir / "precinct_bundle.json", bundle_text)
        if self.part_dir is not None:
            write_fsync(self.part_dir / "precinct_bundle.json", bundle_text)
            write_fsync(self.part_dir / "closing_tape.txt", self.closing_tape)
        self.state = "closed-exported"
        # Secret key is retained only in process memory until reset; it is never exported.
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

    def snapshot(self) -> dict[str, Any]:
        fingerprint = public_key_fingerprint(self.public_key) if self.public_key else None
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
            "scanner_mode": detect_scanner_mode(),
            "has_bundle": self.bundle is not None,
            "data_dir": str(self.data_root) if self.data_root else None,
            "part_dir": str(self.part_dir) if self.part_dir else None,
            "batches_written": self.batch_number,
            "batch_size": batch_size(),
        }

    def _write_batch_checkpoint(self) -> Path:
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        if self.part_dir is None:
            raise SessionError("no Election Day data directory is configured")
        if not self.pending_batch:
            raise SessionError("no ballots pending for a batch checkpoint")
        self.batch_number += 1
        shuffled = prepare_exported_cvrs(self.pending_batch)
        fingerprint = public_key_fingerprint(self.public_key)
        payload = {
            "election_id": self.spec["election_id"],
            "precinct_id": self.spec["precinct_id"],
            "batch_number": self.batch_number,
            "contests": self._contest_payload(),
            "cvrs": shuffled,
            "tally": tally_from_cvrs(shuffled, self.spec["contests"]),
            "public_key_fingerprint": fingerprint,
        }
        checkpoint = self._sign_document(BATCH_FORMAT, payload)
        path = self.part_dir / f"batch_{self.batch_number:04d}.json"
        text = json.dumps(checkpoint, indent=2, sort_keys=True) + "\n"
        write_fsync(path, text)
        digest = sha3_256_hex(path.read_bytes())
        self.audit.record(
            "batch_checkpoint_written",
            {
                "batch_number": self.batch_number,
                "ballot_count": len(shuffled),
                "checkpoint_sha3_256": digest,
                "public_key_fingerprint": fingerprint,
            },
        )
        self.pending_batch = []
        self.checkpoint_paths.append(path)
        return path

    def _sign_document(self, fmt: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        payload_bytes = canonical_json(payload)
        signature = sign_bytes(self.secret_key, payload_bytes, deterministic=True)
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
