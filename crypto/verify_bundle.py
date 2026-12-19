#!/usr/bin/env python3
"""Offline verifier for Republic Ballot OS precinct bundles and recovery parts.

Checks a single signed session bundle, or a multi-part power-loss recovery
directory containing signed batch checkpoints from one or more boots.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from crypto.audit_log import canonical_json, sha3_256_hex, verify_chain
from crypto.cvr import verify_exported_cvrs
from crypto.pq_sign import ALGORITHM, decode_hex, public_key_fingerprint, verify_bytes

BUNDLE_FORMAT = "republic-ballot-os-precinct-bundle"
BATCH_FORMAT = "republic-ballot-os-batch-checkpoint"
BUNDLE_VERSION = "0.1.2"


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


def verify_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Return a structured verification report. ``ok`` is True only if every check passes."""
    return _verify_signed_object(bundle, expected_format=BUNDLE_FORMAT, require_audit=True)


def verify_checkpoint(checkpoint: dict[str, Any]) -> dict[str, Any]:
    """Verify one ML-DSA-65-signed, shuffled batch checkpoint."""
    return _verify_signed_object(checkpoint, expected_format=BATCH_FORMAT, require_audit=False)


def verify_bundle_file(path: Path) -> dict[str, Any]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    return verify_bundle(bundle)


def verify_path(path: Path) -> dict[str, Any]:
    """Verify a bundle file or a single-/multi-part recovery directory."""
    if path.is_file():
        report = verify_bundle_file(path)
        report["mode"] = "bundle"
        fingerprint = _fingerprint_from_file(path)
        tally = _tally_from_bundle_file(path) if report["ok"] else None
        ballots = tally.get("ballots_cast") if isinstance(tally, dict) else 0
        report["parts"] = [
            {
                "id": path.name,
                "ok": report["ok"],
                "detail": (
                    f"verified fingerprint {fingerprint} ballots={ballots}"
                    if report["ok"]
                    else "bundle verification failed"
                ),
                "fingerprint": fingerprint,
                "tally": tally,
                "checks": report["checks"],
            }
        ]
        report["combined_tally"] = report["parts"][0]["tally"]
        return report
    if path.is_dir():
        return verify_recovery_directory(path)
    return {
        "ok": False,
        "mode": "missing",
        "checks": [{"name": "path", "ok": False, "detail": f"not found: {path}"}],
        "parts": [],
        "combined_tally": None,
    }


def verify_recovery_directory(root: Path) -> dict[str, Any]:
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
        part_report = verify_part(part)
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
    return {
        "ok": all(check["ok"] for check in checks) and bool(checks),
        "mode": "recovery",
        "checks": checks,
        "parts": part_reports,
        "combined_tally": combined,
    }


def discover_parts(root: Path) -> list[Path]:
    named = sorted(
        entry
        for entry in root.iterdir()
        if entry.is_dir() and (entry.name.startswith("part_") or entry.name.startswith("session"))
    )
    if named:
        return named
    if (root / "precinct_bundle.json").exists() or list(root.glob("batch_*.json")):
        return [root]
    nested = sorted(
        entry
        for entry in root.iterdir()
        if entry.is_dir()
        and ((entry / "precinct_bundle.json").exists() or list(entry.glob("batch_*.json")))
    )
    return nested


def verify_part(part: Path) -> dict[str, Any]:
    """Verify one boot's closing bundle and/or signed batch checkpoints."""
    bundle_path = part / "precinct_bundle.json"
    batch_paths = sorted(part.glob("batch_*.json"))
    checks: list[dict[str, Any]] = []
    fingerprints: set[str] = set()
    tally: dict[str, Any] | None = None
    batch_cvrs: list[dict[str, Any]] = []
    contests: list[dict[str, Any]] = []

    if not bundle_path.exists() and not batch_paths:
        return {
            "id": part.name,
            "ok": False,
            "detail": "part contains neither a signed bundle nor batch checkpoints",
            "fingerprint": None,
            "tally": None,
            "checks": [{"name": "contents", "ok": False, "detail": "empty part"}],
        }

    for batch_path in batch_paths:
        checkpoint = json.loads(batch_path.read_text(encoding="utf-8"))
        report = verify_checkpoint(checkpoint)
        checks.append(
            {
                "name": batch_path.name,
                "ok": report["ok"],
                "detail": "checkpoint valid" if report["ok"] else _first_failure(report),
            }
        )
        fingerprint = checkpoint.get("public_key_fingerprint")
        if fingerprint:
            fingerprints.add(fingerprint)
        if report["ok"]:
            payload = checkpoint.get("payload") or {}
            batch_cvrs.extend(payload.get("cvrs") or [])
            if payload.get("contests"):
                contests = payload["contests"]

    if bundle_path.exists():
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        report = verify_bundle(bundle)
        checks.append(
            {
                "name": "precinct_bundle.json",
                "ok": report["ok"],
                "detail": "bundle valid" if report["ok"] else _first_failure(report),
            }
        )
        fingerprint = bundle.get("public_key_fingerprint")
        if fingerprint:
            fingerprints.add(fingerprint)
        if report["ok"]:
            tally = (bundle.get("payload") or {}).get("tally")
            contests = (bundle.get("payload") or {}).get("contests") or contests
    elif batch_cvrs and contests:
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
    return {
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


def _verify_signed_object(
    document: dict[str, Any],
    *,
    expected_format: str,
    require_audit: bool,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    if document.get("format") != expected_format:
        add("format", False, f"unexpected format {document.get('format')!r}")
        return _report(checks)
    add("format", True, expected_format)

    if document.get("algorithm") != ALGORITHM:
        add("algorithm", False, f"expected {ALGORITHM}, got {document.get('algorithm')!r}")
    else:
        add("algorithm", True, ALGORITHM)

    payload = document.get("payload")
    if not isinstance(payload, dict):
        add("payload", False, "missing payload object")
        return _report(checks)

    payload_bytes = canonical_json(payload)
    payload_hash = sha3_256_hex(payload_bytes)
    declared_hash = document.get("payload_sha3_256")
    add(
        "payload_sha3_256",
        declared_hash == payload_hash,
        payload_hash if declared_hash == payload_hash else "payload hash mismatch",
    )

    try:
        public_key = decode_hex(document["public_key_hex"])
        signature = decode_hex(document["signature_hex"])
        signature_ok = verify_bytes(public_key, payload_bytes, signature)
        fingerprint = public_key_fingerprint(public_key)
        declared_fp = document.get("public_key_fingerprint")
        add(
            "ml_dsa_65_signature",
            signature_ok,
            "signature valid" if signature_ok else "signature invalid or tampered",
        )
        add(
            "public_key_fingerprint",
            declared_fp == fingerprint,
            fingerprint if declared_fp == fingerprint else "fingerprint mismatch",
        )
    except Exception as exc:
        add("ml_dsa_65_signature", False, f"could not verify signature: {exc}")

    if require_audit:
        audit_ok, audit_detail = verify_chain("audit", payload.get("audit_log", []))
        add("audit_hash_chain", audit_ok, audit_detail)
        _check_audit_events(payload.get("audit_log", []), add)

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

    return _report(checks)


def _check_audit_events(records: list[dict[str, Any]], add) -> None:
    allowed = {
        "precinct_open",
        "zero_tape_printed",
        "hardware_error",
        "batch_checkpoint_written",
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


def _report(checks: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "ok": all(check["ok"] for check in checks) and bool(checks),
        "checks": checks,
    }


def _first_failure(report: dict[str, Any]) -> str:
    for check in report.get("checks", []):
        if not check.get("ok"):
            return f"{check.get('name')}: {check.get('detail')}"
    return "verification failed"


def _fingerprint_from_file(path: Path) -> str | None:
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("public_key_fingerprint")
    except Exception:
        return None


def _tally_from_bundle_file(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("payload", {}).get("tally")
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Republic Ballot OS precinct bundle or multi-part recovery directory."
    )
    parser.add_argument(
        "bundle",
        type=Path,
        help="Path to an exported precinct bundle JSON or a recovery directory",
    )
    parser.add_argument("--json", action="store_true", help="Print the full verification report as JSON")
    args = parser.parse_args(argv)

    report = verify_path(args.bundle)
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
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
