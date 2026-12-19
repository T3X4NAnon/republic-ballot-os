"""In-memory precinct session: open, scan, tally, close, and export."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from PIL import Image

from crypto.audit_log import AuditLog, CvrLedger, canonical_json, sha3_256_hex, utc_now
from crypto.pq_sign import (
    ALGORITHM,
    encode_hex,
    generate_keypair,
    public_key_fingerprint,
    sign_bytes,
)
from crypto.verify_bundle import BUNDLE_FORMAT, BUNDLE_VERSION, tally_from_cvrs, verify_bundle
from tabulator.ballot_spec import load_ballot_spec
from tabulator.omr import interpret_ballot, render_overlay
from tabulator.printer import (
    ballot_audit_line,
    closing_tally_tape,
    emit_receipt,
    opening_zero_tape,
)
from tabulator.scanner import DemoScanner, SaneScanner, ScannerError, detect_scanner_mode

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
    ) -> None:
        self.spec = load_ballot_spec(spec_path)
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reset()

    def reset(self) -> None:
        self.state = "closed"
        self.public_key: bytes | None = None
        self.secret_key: bytes | None = None
        self.audit = AuditLog()
        self.cvrs = CvrLedger()
        self.ballots: list[dict[str, Any]] = []
        self.zero_tape = ""
        self.closing_tape = ""
        self.bundle: dict[str, Any] | None = None
        self.demo_scanner = DemoScanner(self.spec)
        self.opened_at: str | None = None
        self.closed_at: str | None = None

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
        return self.snapshot()

    def scan_ballot(self, mode: str | None = None) -> dict[str, Any]:
        if self.state != "open":
            raise SessionError("open the precinct before scanning ballots")
        ballot_id = f"B-{len(self.ballots) + 1:04d}"
        image_path = self.work_dir / f"{ballot_id}.png"
        scan_mode = mode or detect_scanner_mode()
        if scan_mode == "sane":
            try:
                scan_info = SaneScanner().scan(image_path)
            except ScannerError:
                scan_info = self.demo_scanner.scan(image_path)
                scan_info["fallback"] = "sane-unavailable"
        else:
            scan_info = self.demo_scanner.scan(image_path)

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
        cvr_record = self.cvrs.record_cvr(cvr_body)
        self.audit.record(
            "ballot_scanned",
            {
                "ballot_id": ballot_id,
                "image_sha3_256": image_hash,
                "cvr_hash": cvr_record["hash"],
                "ballot_status": interpretation["ballot_status"],
            },
        )
        if interpretation["needs_adjudication"]:
            self.audit.record(
                "ballot_flagged",
                {"ballot_id": ballot_id, "reason": "marginal-or-overvote"},
            )

        ballot = {
            "ballot_id": ballot_id,
            "image_path": str(image_path),
            "overlay_path": str(overlay_path),
            "image_sha3_256": image_hash,
            "interpretation": interpretation,
            "cvr": cvr_record,
            "audit_line": ballot_audit_line(ballot_id, interpretation, cvr_record["hash"]),
        }
        self.ballots.append(ballot)
        emit_receipt(
            "\n".join(item["audit_line"] for item in self.ballots) + "\n",
            self.work_dir / "batch_audit.txt",
        )
        return ballot

    def tally(self) -> dict[str, Any]:
        return tally_from_cvrs(self.cvrs.records, self.spec["contests"])

    def close_precinct(self) -> dict[str, Any]:
        if self.state != "open":
            raise SessionError("precinct is not open")
        if self.public_key is None or self.secret_key is None:
            raise SessionError("precinct keys are missing")
        self.closed_at = utc_now()
        tally = self.tally()
        self.audit.record(
            "precinct_close",
            {
                "closed_at": self.closed_at,
                "ballots_cast": tally["ballots_cast"],
                "cvr_head": self.cvrs.head,
            },
        )
        payload = {
            "election_id": self.spec["election_id"],
            "election_name": self.spec["election_name"],
            "precinct_id": self.spec["precinct_id"],
            "precinct_name": self.spec["precinct_name"],
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
            "contests": [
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
            ],
            "audit_log": self.audit.records,
            "cvrs": self.cvrs.records,
            "tally": tally,
        }
        payload_bytes = canonical_json(payload)
        signature = sign_bytes(self.secret_key, payload_bytes, deterministic=True)
        fingerprint = public_key_fingerprint(self.public_key)
        self.bundle = {
            "format": BUNDLE_FORMAT,
            "version": BUNDLE_VERSION,
            "algorithm": ALGORITHM,
            "hash": "SHA3-256",
            "public_key_hex": encode_hex(self.public_key),
            "public_key_fingerprint": fingerprint,
            "payload": payload,
            "payload_sha3_256": sha3_256_hex(payload_bytes),
            "signature_hex": encode_hex(signature),
        }
        signature_fp = hashlib.sha3_256(signature).hexdigest()
        self.closing_tape = closing_tally_tape(
            self.spec,
            tally,
            fingerprint,
            self.audit.head,
            signature_fp,
        )
        emit_receipt(self.closing_tape, self.work_dir / "closing_tape.txt")
        bundle_path = self.work_dir / "precinct_bundle.json"
        bundle_path.write_text(json.dumps(self.bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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
            "cvr_head": self.cvrs.head,
            "tally": self.tally() if self.cvrs.records or self.state != "closed" else self.tally(),
            "zero_tape": self.zero_tape,
            "closing_tape": self.closing_tape,
            "scanner_mode": detect_scanner_mode(),
            "has_bundle": self.bundle is not None,
        }
