"""Paper audit receipt generator with CUPS output and text preview fallback."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from crypto.audit_log import utc_now

PRINT_TIMEOUT = 60


def format_fingerprint(fingerprint: str) -> str:
    """Group a hex fingerprint so witnesses can compare it by eye."""
    compact = fingerprint.replace(" ", "").strip()
    return " ".join(compact[index : index + 8] for index in range(0, len(compact), 8))


def opening_zero_tape(spec: dict[str, Any], public_key_fingerprint: str, chain_head: str, *, os_verification: dict[str, Any] | None = None) -> str:
    grouped = format_fingerprint(public_key_fingerprint)
    lines = [
        "REPUBLIC BALLOT OS  v0.1.3",
        "PRECINCT OPENING ZERO TAPE",
        f"Printed: {utc_now()}",
        f"Election: {spec['election_name']}",
        f"Jurisdiction: {spec['jurisdiction']}",
        f"Precinct: {spec['precinct_id']}  {spec['precinct_name']}",
        "-" * 42,
        "All contest totals must read zero before polls open.",
        "",
    ]
    lines.extend(_contest_totals(spec, zero=True))
    lines.extend(
        [
            "-" * 42,
            "Ballots cast .............. 0",
            f"SHA3-256 chain head ....... {chain_head}",
            "",
            "ML-DSA-65 PUBLIC KEY SHA3-256 FINGERPRINT",
            "Compare this value with the kiosk status strip.",
            grouped,
            public_key_fingerprint,
            "",
            *_os_verification_lines(os_verification),
            "Witness 1 signature: ____________________",
            "Witness 2 signature: ____________________",
            "Witness 1 fingerprint check: ____________",
            "Witness 2 fingerprint check: ____________",
            "",
        ]
    )
    return "\n".join(lines)


def ballot_audit_line(ballot_id: str, interpretation: dict[str, Any], cvr_hash: str) -> str:
    flags = []
    for contest_id, result in interpretation["contests"].items():
        if result["status"] in {"overvote", "marginal"}:
            flags.append(f"{contest_id}:{result['status']}")
    flag_text = ",".join(flags) if flags else "none"
    return (
        f"{ballot_id}  status={interpretation['ballot_status']}  "
        f"flags={flag_text}  cvr={cvr_hash[:16]}"
    )


def closing_tally_tape(
    spec: dict[str, Any],
    tally: dict[str, Any],
    public_key_fingerprint: str,
    chain_head: str,
    signature_fingerprint: str,
) -> str:
    grouped = format_fingerprint(public_key_fingerprint)
    lines = [
        "REPUBLIC BALLOT OS  v0.1.3",
        "PRECINCT CLOSING TALLY TAPE",
        f"Printed: {utc_now()}",
        f"Election: {spec['election_name']}",
        f"Precinct: {spec['precinct_id']}  {spec['precinct_name']}",
        "-" * 42,
    ]
    for contest in spec["contests"]:
        bucket = tally["contests"][contest["id"]]
        lines.append(contest["title"])
        for candidate in contest["candidates"]:
            count = bucket["candidates"][candidate["id"]]
            lines.append(f"  {candidate['name']:<28} {count:>5}")
        lines.append(f"  {'Undervotes':<28} {bucket['undervotes']:>5}")
        lines.append(f"  {'Overvotes':<28} {bucket['overvotes']:>5}")
        lines.append("")
    lines.extend(
        [
            "-" * 42,
            f"Ballots cast .............. {tally['ballots_cast']}",
            f"Ballots accepted .......... {tally['ballots_accepted']}",
            f"Held for adjudication ..... {tally['ballots_adjudicate']}",
            f"SHA3-256 chain head ....... {chain_head}",
            "",
            "ML-DSA-65 PUBLIC KEY SHA3-256 FINGERPRINT",
            "Must match the opening zero tape and kiosk status strip.",
            grouped,
            public_key_fingerprint,
            f"Bundle signature SHA3-256 . {signature_fingerprint}",
            "",
            "Witness 1 signature: ____________________",
            "Witness 2 signature: ____________________",
            "Witness 1 fingerprint check: ____________",
            "Witness 2 fingerprint check: ____________",
            "",
        ]
    )
    return "\n".join(lines)


def emit_receipt(text: str, output_path: str | Path, *, printer: str | None = None) -> dict[str, Any]:
    """Write a receipt and send it to CUPS when ``lp`` is available."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    printed = False
    detail = "preview only; CUPS lp not available"
    if shutil.which("lp"):
        command = ["lp"]
        if printer:
            if printer.startswith("-"):
                return {
                    "path": str(path),
                    "printed": False,
                    "detail": "refusing unsafe printer name",
                    "preview": text,
                }
            command.extend(["-d", printer])
        command.extend(["--", str(path)])
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=PRINT_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            return {
                "path": str(path),
                "printed": False,
                "detail": "lp timed out",
                "preview": text,
            }
        printed = result.returncode == 0
        detail = result.stdout.strip() or result.stderr.strip() or ("printed" if printed else "lp failed")
    return {"path": str(path), "printed": printed, "detail": detail, "preview": text}


def _contest_totals(spec: dict[str, Any], *, zero: bool) -> list[str]:
    lines: list[str] = []
    for contest in spec["contests"]:
        lines.append(contest["title"])
        for candidate in contest["candidates"]:
            lines.append(f"  {candidate['name']:<28} {0 if zero else '':>5}")
        lines.append("")
    return lines


OS_VERIFICATION_FAILURE_STATUSES = {
    "mismatch",
    "manifest-mismatch",
    "invalid-manifest",
    "missing-manifest",
    "missing-squashfs",
    "missing-status",
    "error",
}
OS_VERIFICATION_FAILURE_WARNING = (
    "WARNING: OS VERIFICATION FAILED — DO NOT USE FOR OFFICIAL ELECTION"
)


def _os_verification_lines(os_verification: dict[str, Any] | None) -> list[str]:
    if not os_verification:
        return []
    status = str(os_verification.get("status") or "unknown")
    sha256_hex = os_verification.get("computed_sha256")
    sha3_hex = os_verification.get("computed_sha3_256")
    ok = bool(os_verification.get("ok"))
    if status == "verified" and ok and sha256_hex and sha3_hex:
        return [
            "OS SQUASHFS HASH VERIFICATION",
            "Status: VERIFIED AT BOOT",
            "Compare OS hashes against the published release manifest.",
            f"OS SquashFS SHA-256:   {format_fingerprint(str(sha256_hex))}",
            f"  {sha256_hex}",
            f"OS SquashFS SHA3-256:  {format_fingerprint(str(sha3_hex))}",
            f"  {sha3_hex}",
            "",
        ]
    if status == "not-booted-live" and ok:
        return [
            "OS SQUASHFS HASH VERIFICATION",
            f"Status: {status.upper()}",
            "Live SquashFS self-check runs on the booted ISO image.",
            "",
        ]
    return [
        "OS SQUASHFS HASH VERIFICATION",
        f"Status: {status.upper()}",
        OS_VERIFICATION_FAILURE_WARNING,
        "",
    ]
