#!/usr/bin/env python3
"""Offline verifier for Republic Ballot OS precinct bundles and recovery parts.

Checks a single signed session bundle, a running per-ballot ``state.json``
snapshot, or a multi-part power-loss recovery directory from one or more boots.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from crypto.audit_log import canonical_json, sha3_256_hex, verify_chain
from crypto.liboqs import LiboqsError
from crypto.cvr import verify_exported_cvrs
from crypto.sealed_audit import (
    CUSTODY_DIR_NAME,
    custody_filename,
    inspect_custody_record,
    load_custody_record,
    public_commitment_allowlist_ok,
    public_payload_leaks_custody,
)
from crypto.pq_sign import (
    ALGORITHM,
    LEGACY_ALGORITHM,
    SUPPORTED_ALGORITHMS,
    decode_hex,
    public_key_fingerprint,
    verify_bytes,
)

BUNDLE_FORMAT = "republic-ballot-os-precinct-bundle"
STATE_FORMAT = "republic-ballot-os-running-state"
BATCH_FORMAT = "republic-ballot-os-batch-checkpoint"
BUNDLE_VERSION = "0.1.6"
LEGACY_WARNING = (
    "WARNING: legacy ML-DSA-65 record accepted for backward compatibility; "
    "this record does not meet CNSA 2.0, which requires ML-DSA-87. "
    "Use --require-cnsa2 to reject legacy records."
)


class RecordLoadError(ValueError):
    """Raised when a signed record cannot be read as a JSON object."""


def tally_from_cvrs(cvrs: list[dict[str, Any]], contests: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute contest totals from accepted CVRs.

    Ballots flagged for bipartisan adjudication are excluded from the official
    contest totals. Overvotes and undervotes add no candidate vote.
    """
    tally: dict[str, Any] = {
        "ballots_cast": len(cvrs),
        "ballots_accepted": 0,
        "ballots_adjudicate": 0,
        "contests": {},
    }
    for contest in contests:
        tally["contests"][contest["id"]] = {
            "title": contest["title"],
            "vote_for": contest.get("vote_for", 1),
            "candidates": {candidate["id"]: 0 for candidate in contest["candidates"]},
            "candidate_names": {
                candidate["id"]: candidate.get("name", candidate["id"])
                for candidate in contest["candidates"]
            },
            "undervotes": 0,
            "overvotes": 0,
        }

    for record in cvrs:
        cvr = record["cvr"] if "cvr" in record else record
        if cvr.get("ballot_status") == "adjudicate":
            tally["ballots_adjudicate"] += 1
            continue
        tally["ballots_accepted"] += 1
        for contest_id, result in cvr.get("contests", {}).items():
            bucket = tally["contests"].get(contest_id)
            if bucket is None:
                continue
            status = result.get("status")
            if status == "valid":
                for candidate_id in result.get("selections", []):
                    if candidate_id in bucket["candidates"]:
                        bucket["candidates"][candidate_id] += 1
            elif status == "undervote":
                bucket["undervotes"] += 1
            elif status == "overvote":
                bucket["overvotes"] += 1
    return tally


def combine_tallies(tallies: list[dict[str, Any]]) -> dict[str, Any]:
    """Sum verified per-part tallies into one precinct total."""
    if not tallies:
        return {
            "ballots_cast": 0,
            "ballots_accepted": 0,
            "ballots_adjudicate": 0,
            "contests": {},
        }
    combined = tally_from_cvrs([], [])
    combined["contests"] = {}
    for tally in tallies:
        combined["ballots_cast"] += int(tally.get("ballots_cast", 0))
        combined["ballots_accepted"] += int(tally.get("ballots_accepted", 0))
        combined["ballots_adjudicate"] += int(tally.get("ballots_adjudicate", 0))
        for contest_id, bucket in tally.get("contests", {}).items():
            target = combined["contests"].setdefault(
                contest_id,
                {
                    "title": bucket.get("title", contest_id),
                    "vote_for": bucket.get("vote_for", 1),
                    "candidates": {cid: 0 for cid in bucket.get("candidates", {})},
                    "candidate_names": dict(bucket.get("candidate_names", {})),
                    "undervotes": 0,
                    "overvotes": 0,
                },
            )
            for candidate_id, count in bucket.get("candidates", {}).items():
                target["candidates"][candidate_id] = target["candidates"].get(candidate_id, 0) + int(count)
            target["undervotes"] += int(bucket.get("undervotes", 0))
            target["overvotes"] += int(bucket.get("overvotes", 0))
            target["candidate_names"].update(bucket.get("candidate_names", {}))
    return combined


def verify_bundle(bundle: dict[str, Any], *, allow_legacy: bool = True) -> dict[str, Any]:
    """Return a structured verification report. ``ok`` is True only if every check passes."""
    return _verify_signed_object(bundle, expected_format=BUNDLE_FORMAT, require_audit=True, allow_legacy=allow_legacy)


def verify_state(state: dict[str, Any], *, allow_legacy: bool = True) -> dict[str, Any]:
    """Verify one ML-DSA-87-signed (or legacy ML-DSA-65), shuffled per-ballot running snapshot."""
    return _verify_signed_object(state, expected_format=STATE_FORMAT, require_audit=False, allow_legacy=allow_legacy)


def verify_checkpoint(checkpoint: dict[str, Any], *, allow_legacy: bool = True) -> dict[str, Any]:
    """Verify one ML-DSA-87-signed (or legacy ML-DSA-65), shuffled legacy batch checkpoint."""
    return _verify_signed_object(checkpoint, expected_format=BATCH_FORMAT, require_audit=False, allow_legacy=allow_legacy)


def load_json_document(path: Path) -> dict[str, Any]:
    """Load a signed JSON object, failing closed on empty or corrupt files."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RecordLoadError(f"could not read {path.name}: {exc}") from exc
    if not raw.strip():
        raise RecordLoadError(f"{path.name} is zero-length or empty")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecordLoadError(f"{path.name} is corrupt JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise RecordLoadError(f"{path.name} is not a JSON object")
    return document


def verify_bundle_file(path: Path, *, allow_legacy: bool = True) -> dict[str, Any]:
    try:
        document = load_json_document(path)
    except RecordLoadError as exc:
        return {
            "ok": False,
            "checks": [{"name": "json", "ok": False, "detail": str(exc)}],
        }
    return verify_signed_document(document, allow_legacy=allow_legacy)


def verify_signed_document(document: dict[str, Any], *, allow_legacy: bool = True) -> dict[str, Any]:
    fmt = document.get("format")
    if fmt == STATE_FORMAT:
        return verify_state(document, allow_legacy=allow_legacy)
    if fmt == BATCH_FORMAT:
        return verify_checkpoint(document, allow_legacy=allow_legacy)
    return verify_bundle(document, allow_legacy=allow_legacy)


def verify_path(path: Path, *, allow_legacy: bool = True) -> dict[str, Any]:
    """Verify a bundle file or a single-/multi-part recovery directory."""
    if path.is_file():
        report = verify_bundle_file(path, allow_legacy=allow_legacy)
        report["mode"] = "bundle"
        fingerprint = _fingerprint_from_file(path)
        tally = _tally_from_signed_file(path) if report["ok"] else None
        ballots = tally.get("ballots_cast") if isinstance(tally, dict) else 0
        report["parts"] = [
            {
                "id": path.name,
                "ok": report["ok"],
                "detail": (
                    f"verified fingerprint {fingerprint} ballots={ballots}"
                    if report["ok"]
                    else _first_failure(report)
                ),
                "fingerprint": fingerprint,
                "tally": tally,
                "checks": report["checks"],
            }
        ]
        report["combined_tally"] = report["parts"][0]["tally"]
        return report
    if path.is_dir():
        return verify_recovery_directory(path, allow_legacy=allow_legacy)
    return {
        "ok": False,
        "mode": "missing",
        "checks": [{"name": "path", "ok": False, "detail": f"not found: {path}"}],
        "parts": [],
        "combined_tally": None,
    }


def verify_recovery_directory(root: Path, *, allow_legacy: bool = True) -> dict[str, Any]:
    """Verify every session part under ``root`` and combine verified totals."""
    parts = discover_parts(root)
    checks: list[dict[str, Any]] = []
    part_reports: list[dict[str, Any]] = []
    verified_tallies: list[dict[str, Any]] = []

    if not parts:
        checks.append({"name": "parts", "ok": False, "detail": f"no session parts found in {root}"})
        return {
            "ok": False,
            "mode": "recovery",
            "checks": checks,
            "parts": [],
            "combined_tally": None,
        }

    checks.append({"name": "parts", "ok": True, "detail": f"{len(parts)} session part(s)"})
    for part in parts:
        part_report = verify_part(part, allow_legacy=allow_legacy)
        part_reports.append(part_report)
        checks.append(
            {
                "name": f"part:{part_report['id']}",
                "ok": part_report["ok"],
                "detail": part_report["detail"],
            }
        )
        if part_report["ok"] and part_report.get("tally") is not None:
            verified_tallies.append(part_report["tally"])

    combined = combine_tallies(verified_tallies) if verified_tallies else None
    result: dict[str, Any] = {
        "ok": all(check["ok"] for check in checks) and bool(checks),
        "mode": "recovery",
        "checks": checks,
        "parts": part_reports,
        "combined_tally": combined,
        "legacy_algorithm": any(part.get("legacy_algorithm", False) for part in part_reports),
    }
    if any(part.get("warnings") for part in part_reports):
        result["warnings"] = [LEGACY_WARNING]
    return result


def inspect_prior_parts(root: Path, *, exclude: Path | None = None, allow_legacy: bool = True) -> dict[str, Any]:
    """Read-only count of verified ballots in prior ``part_XX`` directories.

    Prior parts are never modified. The returned count includes only parts
    whose signatures and tallies verify.
    """
    recovered = 0
    failed: list[str] = []
    inspected = 0
    exclude_resolved = exclude.resolve() if exclude is not None else None
    if not root.exists():
        return {
            "prior_parts_recovered": 0,
            "prior_parts_ok": True,
            "prior_parts_inspected": 0,
            "prior_parts_failed": [],
        }
    for part in discover_parts(root):
        if exclude_resolved is not None and part.resolve() == exclude_resolved:
            continue
        inspected += 1
        report = verify_part(part, allow_legacy=allow_legacy)
        if report["ok"] and isinstance(report.get("tally"), dict):
            recovered += int(report["tally"].get("ballots_cast", 0))
        else:
            failed.append(part.name)
    return {
        "prior_parts_recovered": recovered,
        "prior_parts_ok": not failed,
        "prior_parts_inspected": inspected,
        "prior_parts_failed": failed,
    }


def discover_parts(root: Path) -> list[Path]:
    named = sorted(
        entry
        for entry in root.iterdir()
        if entry.is_dir() and (entry.name.startswith("part_") or entry.name.startswith("session"))
    )
    if named:
        return named
    if _directory_has_records(root):
        return [root]
    nested = sorted(entry for entry in root.iterdir() if entry.is_dir() and _directory_has_records(entry))
    return nested


def verify_part(part: Path, *, allow_legacy: bool = True) -> dict[str, Any]:
    """Verify one boot's closing bundle, running snapshot, or legacy batches."""
    bundle_path = _first_existing(part, ("bundle.json", "precinct_bundle.json"))
    state_path = part / "state.json"
    batch_paths = _json_records(part, "batch_*.json")
    checks: list[dict[str, Any]] = []
    fingerprints: set[str] = set()
    tally: dict[str, Any] | None = None
    batch_cvrs: list[dict[str, Any]] = []
    contests: list[dict[str, Any]] = []

    if bundle_path is None and not state_path.exists() and not batch_paths:
        return {
            "id": part.name,
            "ok": False,
            "detail": "part contains no valid verified record",
            "fingerprint": None,
            "tally": None,
            "checks": [{"name": "contents", "ok": False, "detail": "empty part"}],
        }

    if bundle_path is not None:
        loaded = _load_and_verify(bundle_path, verify_bundle, allow_legacy=allow_legacy)
        checks.append(loaded["check"])
        document = loaded.get("document")
        if isinstance(document, dict):
            fingerprint = document.get("public_key_fingerprint")
            if fingerprint:
                fingerprints.add(fingerprint)
            if loaded["ok"]:
                tally = (document.get("payload") or {}).get("tally")
                contests = (document.get("payload") or {}).get("contests") or contests
        if batch_paths and bundle_path.name == "precinct_bundle.json":
            contests = _verify_legacy_batches(
                batch_paths, checks, fingerprints, batch_cvrs, contests, allow_legacy=allow_legacy,
            )
    elif state_path.exists():
        loaded = _load_and_verify(state_path, verify_state, allow_legacy=allow_legacy)
        checks.append(loaded["check"])
        document = loaded.get("document")
        if isinstance(document, dict):
            fingerprint = document.get("public_key_fingerprint")
            if fingerprint:
                fingerprints.add(fingerprint)
            if loaded["ok"]:
                payload = document.get("payload") or {}
                tally = payload.get("tally")
                contests = payload.get("contests") or contests
    else:
        contests = _verify_legacy_batches(
            batch_paths, checks, fingerprints, batch_cvrs, contests, allow_legacy=allow_legacy,
        )
        if batch_cvrs and contests:
            tally = tally_from_cvrs(batch_cvrs, contests)

    if len(fingerprints) > 1:
        checks.append(
            {
                "name": "part_key_binding",
                "ok": False,
                "detail": "part mixes more than one public-key fingerprint",
            }
        )
    elif fingerprints:
        checks.append(
            {
                "name": "part_key_binding",
                "ok": True,
                "detail": next(iter(fingerprints)),
            }
        )

    ok = all(check["ok"] for check in checks) and bool(checks)
    fingerprint = next(iter(fingerprints)) if len(fingerprints) == 1 else None
    ballots = tally.get("ballots_cast") if isinstance(tally, dict) else 0
    part_result: dict[str, Any] = {
        "id": part.name,
        "ok": ok,
        "detail": (
            f"verified fingerprint {fingerprint} ballots={ballots}"
            if ok
            else _first_failure({"checks": checks})
        ),
        "fingerprint": fingerprint,
        "tally": tally if ok else None,
        "checks": checks,
    }
    legacy_checks = [check for check in checks if check.get("legacy_algorithm")]
    part_result["legacy_algorithm"] = bool(legacy_checks)
    if any(check["ok"] for check in legacy_checks):
        part_result["warnings"] = [LEGACY_WARNING]
    return part_result


def _verify_legacy_batches(
    batch_paths: list[Path],
    checks: list[dict[str, Any]],
    fingerprints: set[str],
    batch_cvrs: list[dict[str, Any]],
    contests: list[dict[str, Any]],
    *,
    allow_legacy: bool = True,
) -> list[dict[str, Any]]:
    for batch_path in batch_paths:
        loaded = _load_and_verify(batch_path, verify_checkpoint, allow_legacy=allow_legacy)
        checks.append(loaded["check"])
        document = loaded.get("document")
        if not isinstance(document, dict):
            continue
        fingerprint = document.get("public_key_fingerprint")
        if fingerprint:
            fingerprints.add(fingerprint)
        if loaded["ok"]:
            payload = document.get("payload") or {}
            batch_cvrs.extend(payload.get("cvrs") or [])
            if payload.get("contests"):
                contests = payload["contests"]
    return contests


def _load_and_verify(path: Path, verifier, *, allow_legacy: bool = True) -> dict[str, Any]:
    try:
        document = load_json_document(path)
    except RecordLoadError as exc:
        return {
            "ok": False,
            "document": None,
            "check": {"name": path.name, "ok": False, "detail": str(exc)},
        }
    report = verifier(document, allow_legacy=allow_legacy)
    check: dict[str, Any] = {
        "name": path.name,
        "ok": report["ok"],
        "detail": "record valid" if report["ok"] else _first_failure(report),
    }
    if report.get("legacy_algorithm"):
        check["legacy_algorithm"] = True
    if report["ok"] and report.get("warnings"):
        check["detail"] = "record valid; " + " ".join(report["warnings"])
    return {"ok": report["ok"], "document": document, "check": check}


def _json_records(part: Path, pattern: str) -> list[Path]:
    return sorted(
        path
        for path in part.glob(pattern)
        if path.is_file() and not path.name.endswith(".tmp")
    )


def _first_existing(part: Path, names: tuple[str, ...]) -> Path | None:
    for name in names:
        path = part / name
        if path.exists():
            return path
    return None


def _directory_has_records(path: Path) -> bool:
    if (path / "bundle.json").exists() or (path / "precinct_bundle.json").exists():
        return True
    if (path / "state.json").exists():
        return True
    return bool(_json_records(path, "batch_*.json"))


def _verify_signed_object(
    document: dict[str, Any],
    *,
    expected_format: str,
    require_audit: bool,
    allow_legacy: bool = True,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    if document.get("format") != expected_format:
        add("format", False, f"unexpected format {document.get('format')!r}")
        return _report(checks)
    add("format", True, expected_format)

    declared_alg = document.get("algorithm")
    if declared_alg == ALGORITHM:
        add("algorithm", True, f"{ALGORITHM} (CNSA 2.0 / NIST FIPS 204 Level 5)")
    elif declared_alg == LEGACY_ALGORITHM:
        if allow_legacy is True:
            add("algorithm", True, LEGACY_WARNING)
        else:
            add("algorithm", False, f"legacy {LEGACY_ALGORITHM} rejected: CNSA 2.0 requires {ALGORITHM}")
    else:
        add(
            "algorithm",
            False,
            f"expected {ALGORITHM} (or legacy {LEGACY_ALGORITHM}), got {declared_alg!r}",
        )

    payload = document.get("payload")
    if not isinstance(payload, dict):
        add("payload", False, "missing payload object")
        return _report(checks, algorithm=declared_alg)

    payload_bytes = canonical_json(payload)
    payload_hash = sha3_256_hex(payload_bytes)
    declared_hash = document.get("payload_sha3_256")
    add(
        "payload_sha3_256",
        declared_hash == payload_hash,
        payload_hash if declared_hash == payload_hash else "payload hash mismatch",
    )

    if declared_alg == LEGACY_ALGORITHM and allow_legacy is not True:
        add("ml_dsa_signature", False, f"legacy {LEGACY_ALGORITHM} rejected: CNSA 2.0 requires {ALGORITHM}")
    elif declared_alg not in SUPPORTED_ALGORITHMS:
        add(
            "ml_dsa_signature",
            False,
            f"unsupported or rejected signature algorithm: {declared_alg!r}",
        )
    else:
        try:
            public_key = decode_hex(document["public_key_hex"])
            signature = decode_hex(document["signature_hex"])
            signature_ok = verify_bytes(
                public_key, payload_bytes, signature, algorithm=declared_alg
            )
            fingerprint = public_key_fingerprint(public_key, algorithm=declared_alg)
            declared_fp = document.get("public_key_fingerprint")
            add(
                "ml_dsa_signature",
                signature_ok,
                f"{declared_alg} signature valid"
                if signature_ok
                else f"{declared_alg} signature invalid or tampered",
            )
            add(
                "public_key_fingerprint",
                declared_fp == fingerprint,
                fingerprint if declared_fp == fingerprint else "fingerprint mismatch",
            )
        except LiboqsError:
            raise
        except Exception as exc:
            add("ml_dsa_signature", False, f"could not verify signature: {exc}")

    if require_audit:
        audit_ok, audit_detail = verify_chain("audit", payload.get("audit_log", []))
        add("audit_hash_chain", audit_ok, audit_detail)
        _check_audit_events(payload.get("audit_log", []), add)
        _check_sealed_poll_workers(payload, add)

    cvr_ok, cvr_detail = verify_exported_cvrs(payload.get("cvrs", []))
    add("cvr_shuffled_set", cvr_ok, cvr_detail)

    contests = payload.get("contests", [])
    recomputed = tally_from_cvrs(payload.get("cvrs", []), contests)
    declared_tally = payload.get("tally")
    tally_ok = declared_tally == recomputed
    add(
        "cvr_to_tally_math",
        tally_ok,
        "tally matches CVRs" if tally_ok else "declared tally does not match CVR recomputation",
    )

    return _report(checks, algorithm=declared_alg)


def _check_audit_events(records: list[dict[str, Any]], add) -> None:
    allowed = {
        "boot_clock_check",
        "clock_adjusted",
        "CLOCK_REGRESSION",
        "CLOCK_OUT_OF_WINDOW",
        "CLOCK_SEAL_TAMPER",
        "clock_review_confirmed",
        "clock_confirmed",
        "MONOTONIC_CLOCK_FAULT",
        "precinct_open",
        "zero_tape_printed",
        "tape_reprint",
        "hardware_error",
        "storage_error",
        "batch_checkpoint_written",
        "unauthorized_usb_blocked",
        "unauthorized_usb_alert_dismissed",
        "closing_signoff",
        "precinct_close",
    }
    unexpected = [
        record.get("event")
        for record in records
        if record.get("event") not in allowed
    ]
    add(
        "audit_system_events_only",
        not unexpected,
        "audit log contains system/session events only"
        if not unexpected
        else f"audit log contains per-ballot events: {unexpected}",
    )

    blocked_ids: set[str] = set()
    orphaned_dismissals: list[str] = []
    for record in records:
        ev = record.get("event")
        payload = record.get("payload") or {}
        if ev == "unauthorized_usb_blocked":
            usb_hash = str(payload.get("usb_audit_hash") or "").strip()
            rec_hash = str(record.get("hash") or "").strip()
            if usb_hash:
                blocked_ids.add(usb_hash)
            if rec_hash:
                blocked_ids.add(rec_hash)
        elif ev == "unauthorized_usb_alert_dismissed":
            event_id = str(payload.get("event_id") or "").strip()
            if not event_id or event_id not in blocked_ids:
                orphaned_dismissals.append(event_id or "<missing>")
    add(
        "usb_dismissal_matches_block",
        not orphaned_dismissals,
        "every USB alert dismissal references a preceding blocked USB insertion"
        if not orphaned_dismissals
        else f"orphaned USB alert dismissal(s) without matching preceding block: {orphaned_dismissals}",
    )
    _check_audit_event_order(records, add)


def _check_audit_event_order(records: list[dict[str, Any]], add) -> None:
    events = [record.get("event") for record in records if isinstance(record, dict)]
    order_ok = True
    detail = "clock confirmation, opening, closing sign-off, and close are in order"
    for unique_event in ("clock_confirmed", "closing_signoff", "precinct_close"):
        if events.count(unique_event) > 1:
            order_ok = False
            detail = f"duplicate {unique_event} events are not allowed"
    if "precinct_open" in events:
        if "clock_confirmed" not in events or events.index("clock_confirmed") > events.index("precinct_open"):
            order_ok = False
            detail = "clock_confirmed must precede precinct_open"
    if "precinct_close" in events:
        if "closing_signoff" not in events or events.index("closing_signoff") > events.index("precinct_close"):
            order_ok = False
            detail = "closing_signoff must precede precinct_close"
        close_at = events.index("precinct_close")
        later = events[close_at + 1 :]
        forbidden = [event for event in later if event in {"precinct_open", "clock_confirmed", "closing_signoff"}]
        if forbidden:
            order_ok = False
            detail = "no opening or scanning session events may follow a locked precinct_close"
        close_payload = records[close_at].get("payload") or {}
        if close_payload.get("tally_locked") is not True:
            order_ok = False
            detail = "precinct_close must lock the tally"
    add("audit_event_order", order_ok, detail)


def _check_sealed_poll_workers(payload: dict[str, Any], add) -> None:
    records = payload.get("audit_log") or []
    events = {record.get("event") for record in records if isinstance(record, dict)}
    if "clock_confirmed" not in events and "closing_signoff" not in events:
        return
    leak = public_payload_leaks_custody(payload)
    add(
        "public_bundle_hides_poll_workers",
        leak is None,
        "public bundle contains only poll-worker commitments"
        if leak is None
        else f"public bundle leaks custody material: {leak}",
    )
    commitments = (
        payload.get("poll_worker_commitments")
        if isinstance(payload.get("poll_worker_commitments"), dict)
        else {}
    )
    opening_hashes: list[str] = []
    closing_hashes: list[str] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        body = record.get("payload") or {}
        if record.get("event") == "clock_confirmed":
            opening_hashes.append(str(body.get("commitment_sha3_256") or ""))
        if record.get("event") == "closing_signoff":
            closing_hashes.append(str(body.get("commitment_sha3_256") or ""))
    if len(opening_hashes) > 1 or len(set(opening_hashes)) > 1:
        add("duplicate_opening_commitment", False, "duplicate opening commitment hashes are not allowed")
        return
    if len(closing_hashes) > 1 or len(set(closing_hashes)) > 1:
        add("duplicate_closing_commitment", False, "duplicate closing commitment hashes are not allowed")
        return
    opening_hash = opening_hashes[0] if opening_hashes else None
    closing_hash = closing_hashes[0] if closing_hashes else None
    opening = commitments.get("opening") if isinstance(commitments, dict) else None
    opening_allow_ok, _opening_allow_detail = public_commitment_allowlist_ok(
        opening if isinstance(opening, dict) else None
    )
    opening_ok = (
        opening_allow_ok
        and isinstance(opening, dict)
        and opening.get("kind") == "opening"
        and opening.get("commitment_sha3_256")
        and opening.get("commitment_sha3_256")
        == (opening_hash or payload.get("opening_confirmation_hash"))
    )
    add(
        "opening_poll_worker_commitment",
        bool(opening_ok),
        str((opening or {}).get("commitment_sha3_256") or "missing opening commitment"),
    )
    if "closing_signoff" in events or payload.get("tally_locked"):
        closing = commitments.get("closing") if isinstance(commitments, dict) else None
        closing_allow_ok, _closing_allow_detail = public_commitment_allowlist_ok(
            closing if isinstance(closing, dict) else None
        )
        closing_ok = (
            closing_allow_ok
            and isinstance(closing, dict)
            and closing.get("kind") == "closing"
            and closing.get("commitment_sha3_256")
            and closing.get("commitment_sha3_256")
            == (closing_hash or payload.get("closing_confirmation_hash"))
        )
        add(
            "closing_poll_worker_commitment",
            bool(closing_ok),
            str((closing or {}).get("commitment_sha3_256") or "missing closing commitment"),
        )


def find_custody_dir(bundle_path: Path, custody: Path | None = None) -> Path:
    if custody is not None:
        return Path(custody)
    if bundle_path.is_dir():
        return bundle_path
    sibling = bundle_path.parent / CUSTODY_DIR_NAME
    if sibling.is_dir():
        return sibling
    return bundle_path.parent / CUSTODY_DIR_NAME


def inspect_bundle_poll_workers(
    bundle: dict[str, Any],
    custody_dir: str | Path,
) -> dict[str, Any]:
    """Recover poll-worker names only after bundle verification and custody match."""
    report = verify_bundle(bundle)
    if not report.get("ok"):
        raise ValueError("refusing to inspect sealed workers because bundle verification failed")
    payload = bundle.get("payload") if isinstance(bundle.get("payload"), dict) else bundle
    commitments = payload.get("poll_worker_commitments") if isinstance(payload, dict) else None
    if not isinstance(commitments, dict):
        raise ValueError("bundle has no poll-worker commitments")
    root = Path(custody_dir)
    result: dict[str, Any] = {}
    for kind in ("opening", "closing"):
        public = commitments.get(kind)
        if not public:
            continue
        custody_path = root / custody_filename(kind)
        if not custody_path.is_file() and root.is_dir():
            nested = sorted(root.glob(f"part_*/{CUSTODY_DIR_NAME}/{custody_filename(kind)}"))
            if len(nested) > 1:
                raise ValueError(f"ambiguous custody files for {kind}: {[str(path) for path in nested]}")
            if nested:
                custody_path = nested[0]
        custody = load_custody_record(custody_path)
        result[kind] = inspect_custody_record(public, custody, expected_kind=kind)
    if not result:
        raise ValueError("no poll-worker custody records were recovered")
    return result


def inspect_recovery_poll_workers(root: Path) -> dict[str, Any]:
    recovered: dict[str, Any] = {}
    parts = sorted(path for path in root.iterdir() if path.is_dir() and path.name.startswith("part_"))
    targets = parts or [root]
    for part in targets:
        bundle_path = part / "bundle.json"
        if not bundle_path.is_file():
            bundle_path = part / "precinct_bundle.json"
        if not bundle_path.is_file():
            continue
        document = load_json_document(bundle_path)
        recovered[part.name] = inspect_bundle_poll_workers(
            document,
            part / CUSTODY_DIR_NAME,
        )
    if not recovered:
        raise ValueError("recovery folder has no closed bundle and custody records")
    return recovered


def _report(
    checks: list[dict[str, Any]], *, algorithm: Any = None
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "ok": all(check["ok"] for check in checks) and bool(checks),
        "checks": checks,
    }
    if algorithm is not None:
        report["algorithm"] = algorithm
        report["legacy_algorithm"] = algorithm == LEGACY_ALGORITHM
        if algorithm == LEGACY_ALGORITHM and report["ok"]:
            report["warnings"] = [LEGACY_WARNING]
    return report


def _first_failure(report: dict[str, Any]) -> str:
    for check in report.get("checks", []):
        if not check.get("ok"):
            return f"{check.get('name')}: {check.get('detail')}"
    return "verification failed"


def _fingerprint_from_file(path: Path) -> str | None:
    try:
        return load_json_document(path).get("public_key_fingerprint")
    except Exception:
        return None


def _tally_from_signed_file(path: Path) -> dict[str, Any] | None:
    try:
        return load_json_document(path).get("payload", {}).get("tally")
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Republic Ballot OS precinct bundle, running state, or multi-part recovery directory."
    )
    parser.add_argument(
        "bundle",
        type=Path,
        help="Path to an exported precinct bundle JSON, a running state.json, or a recovery directory",
    )
    parser.add_argument("--json", action="store_true", help="Print the full verification report as JSON")
    parser.add_argument(
        "--require-cnsa2",
        action="store_true",
        help="Require ML-DSA-87 (CNSA 2.0) and reject legacy ML-DSA-65 records",
    )
    parser.add_argument(
        "--inspect-sealed-workers",
        action="store_true",
        help="Open the custody poll-worker record after the bundle and commitment verify",
    )
    parser.add_argument(
        "--custody",
        type=Path,
        default=None,
        help="Custody directory that holds the 0o600 poll-worker records",
    )
    args = parser.parse_args(argv)

    try:
        report = verify_path(args.bundle, allow_legacy=not args.require_cnsa2)
    except LiboqsError as exc:
        print(f"Republic Ballot OS verification: ERROR: {exc}", file=sys.stderr)
        return 2
    if args.inspect_sealed_workers:
        if not report.get("ok"):
            print(
                "Republic Ballot OS verification: ERROR: refusing to inspect sealed workers because verification failed",
                file=sys.stderr,
            )
            return 1
        try:
            if args.bundle.is_dir():
                recovered = inspect_recovery_poll_workers(args.bundle)
            elif args.bundle.is_file():
                document = load_json_document(args.bundle)
                recovered = inspect_bundle_poll_workers(
                    document,
                    find_custody_dir(args.bundle, args.custody),
                )
            else:
                print("Republic Ballot OS verification: ERROR: sealed inspection needs a bundle or recovery folder", file=sys.stderr)
                return 2
        except Exception as exc:
            print(f"Republic Ballot OS verification: ERROR: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(recovered, indent=2, sort_keys=True))
        return 0
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(f"Republic Ballot OS verification: {status}")
        for check in report.get("checks", []):
            mark = "OK " if check["ok"] else "BAD"
            print(f"  [{mark}] {check['name']}: {check['detail']}")
        for part in report.get("parts", []):
            part_status = "PASS" if part.get("ok") else "FAIL"
            print(f"  Part {part.get('id')}: {part_status} — {part.get('detail')}")
            for check in part.get("checks", []):
                mark = "OK " if check["ok"] else "BAD"
                print(f"    [{mark}] {check['name']}: {check['detail']}")
        combined = report.get("combined_tally")
        if combined:
            print("Combined verified totals:")
            print(f"  ballots_cast: {combined.get('ballots_cast')}")
            print(f"  ballots_accepted: {combined.get('ballots_accepted')}")
            print(f"  ballots_adjudicate: {combined.get('ballots_adjudicate')}")
            for contest_id, bucket in combined.get("contests", {}).items():
                print(f"  {bucket.get('title', contest_id)}:")
                for candidate_id, count in bucket.get("candidates", {}).items():
                    name = bucket.get("candidate_names", {}).get(candidate_id, candidate_id)
                    print(f"    {name}: {count}")
    if not args.json:
        for warning in report.get("warnings", []):
            print(warning)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
