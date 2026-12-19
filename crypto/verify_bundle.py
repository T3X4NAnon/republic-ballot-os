#!/usr/bin/env python3
"""Offline verifier for a Republic Ballot OS precinct tally bundle.

Checks, in order:
  1. ML-DSA-65 signature over the canonical payload
  2. SHA3-256 audit-log hash chain
  3. SHA3-256 CVR hash chain
  4. CVR-to-tally arithmetic
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from crypto.audit_log import canonical_json, sha3_256_hex, verify_chain
from crypto.pq_sign import ALGORITHM, decode_hex, public_key_fingerprint, verify_bytes

BUNDLE_FORMAT = "republic-ballot-os-precinct-bundle"
BUNDLE_VERSION = "0.1.0"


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


def verify_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Return a structured verification report. ``ok`` is True only if every check passes."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    if bundle.get("format") != BUNDLE_FORMAT:
        add("format", False, f"unexpected format {bundle.get('format')!r}")
        return _report(checks)
    add("format", True, BUNDLE_FORMAT)

    if bundle.get("algorithm") != ALGORITHM:
        add("algorithm", False, f"expected {ALGORITHM}, got {bundle.get('algorithm')!r}")
    else:
        add("algorithm", True, ALGORITHM)

    payload = bundle.get("payload")
    if not isinstance(payload, dict):
        add("payload", False, "missing payload object")
        return _report(checks)

    payload_bytes = canonical_json(payload)
    payload_hash = sha3_256_hex(payload_bytes)
    declared_hash = bundle.get("payload_sha3_256")
    add(
        "payload_sha3_256",
        declared_hash == payload_hash,
        payload_hash if declared_hash == payload_hash else "payload hash mismatch",
    )

    try:
        public_key = decode_hex(bundle["public_key_hex"])
        signature = decode_hex(bundle["signature_hex"])
        signature_ok = verify_bytes(public_key, payload_bytes, signature)
        fingerprint = public_key_fingerprint(public_key)
        declared_fp = bundle.get("public_key_fingerprint")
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

    audit_ok, audit_detail = verify_chain("audit", payload.get("audit_log", []))
    add("audit_hash_chain", audit_ok, audit_detail)

    cvr_ok, cvr_detail = verify_chain("cvr", payload.get("cvrs", []))
    add("cvr_hash_chain", cvr_ok, cvr_detail)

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


def verify_bundle_file(path: Path) -> dict[str, Any]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    return verify_bundle(bundle)


def _report(checks: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "ok": all(check["ok"] for check in checks) and bool(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Republic Ballot OS precinct bundle offline.")
    parser.add_argument("bundle", type=Path, help="Path to the exported precinct bundle JSON")
    parser.add_argument("--json", action="store_true", help="Print the full verification report as JSON")
    args = parser.parse_args(argv)

    report = verify_bundle_file(args.bundle)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(f"Republic Ballot OS bundle verification: {status}")
        for check in report["checks"]:
            mark = "OK " if check["ok"] else "BAD"
            print(f"  [{mark}] {check['name']}: {check['detail']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
