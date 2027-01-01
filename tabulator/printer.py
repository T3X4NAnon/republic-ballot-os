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


def poll_worker_signoff_lines() -> list[str]:
    """Public tape sign-off blanks. Typed full names are never printed here."""
    return [
        "POLL WORKER SIGN-OFF",
        "Two poll workers confirmed this tape on screen.",
        "Their typed full names are sealed in the audit record",
        "and are not printed on this public tape.",
        "Each poll worker must initial and sign by hand:",
        "",
        "Poll Worker 1 Initials: ______  Signature: ________________",
        "Poll Worker 2 Initials: ______  Signature: ________________",
        "",
    ]


def opening_zero_tape(
    spec: dict[str, Any],
    public_key_fingerprint: str,
    chain_head: str,
    *,
    os_verification: dict[str, Any] | None = None,
    validated_at: str | None = None,
    validated_at_plain: str | None = None,
    opening_confirmation_hash: str | None = None,
) -> str:
    grouped = format_fingerprint(public_key_fingerprint)
    lines = [
        "REPUBLIC BALLOT OS  v0.1.5",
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
            "VALIDATED OPENING DATE AND TIME",
            validated_at_plain or validated_at or utc_now(),
            f"Validated timestamp ....... {validated_at or utc_now()}",
            f"Opening confirmation hash . {opening_confirmation_hash or chain_head}",
            "",
            "ML-DSA-87 PUBLIC KEY SHA3-256 FINGERPRINT",
            "Compare this value with the kiosk status strip.",
            grouped,
            public_key_fingerprint,
            "",
            *_os_verification_lines(os_verification),
            *poll_worker_signoff_lines(),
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
    *,
    opened_at: str | None = None,
    closed_at: str | None = None,
    opened_at_plain: str | None = None,
    closed_at_plain: str | None = None,
    opening_confirmation_hash: str | None = None,
    closing_confirmation_hash: str | None = None,
    root_hash: str | None = None,
) -> str:
    grouped = format_fingerprint(public_key_fingerprint)
    lines = [
        "REPUBLIC BALLOT OS  v0.1.5",
        "PRECINCT CLOSING TALLY TAPE",
        f"Printed: {utc_now()}",
        f"Election: {spec['election_name']}",
        f"Precinct: {spec['precinct_id']}  {spec['precinct_name']}",
        "-" * 42,
        "VALIDATED OPENING AND CLOSING TIMES",
        f"Opened: {opened_at_plain or opened_at or 'not recorded'}",
        f"Closed: {closed_at_plain or closed_at or utc_now()}",
        f"Opening timestamp ......... {opened_at or 'not recorded'}",
        f"Closing timestamp ......... {closed_at or utc_now()}",
        f"Opening confirmation hash . {opening_confirmation_hash or 'not recorded'}",
        f"Closing confirmation hash . {closing_confirmation_hash or 'not recorded'}",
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
            f"Root hash ................. {root_hash or chain_head}",
            "",
            "ML-DSA-87 PUBLIC KEY SHA3-256 FINGERPRINT",
            "Must match the opening zero tape and kiosk status strip.",
            grouped,
            public_key_fingerprint,
            f"Bundle signature SHA3-256 . {signature_fingerprint}",
            "",
            *poll_worker_signoff_lines(),
            "Witness 1 signature: ____________________",
            "Witness 2 signature: ____________________",
            "Witness 1 fingerprint check: ____________",
            "Witness 2 fingerprint check: ____________",
            "",
        ]
    )
    return "\n".join(lines)


REGISTER_HELPER = "/usr/local/sbin/rbo-usb-peripherals.sh"
JOB_WAIT_SECONDS = 20


def _run(command: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def _default_destination() -> str | None:
    result = _run(["lpstat", "-d"], timeout=10)
    if result is None:
        return None
    text = (result.stdout or "").strip()
    prefix = "system default destination:"
    if text.startswith(prefix):
        name = text[len(prefix):].strip()
        return name or None
    return None


def _accepting_queues() -> list[str]:
    result = _run(["lpstat", "-a"], timeout=10)
    if result is None:
        return []
    queues = []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if parts and not parts[0].startswith("-") and "not accepting" not in line:
            queues.append(parts[0])
    return queues


def _register_usb_peripherals() -> None:
    """Re-run the local USB/IPP-USB registration helper when it is installed."""
    if Path(REGISTER_HELPER).is_file():
        _run([REGISTER_HELPER], timeout=60)


def resolve_destination(printer: str | None = None) -> str | None:
    """Find the CUPS queue for an audit tape.

    Uses the requested printer, else the system default, else the first queue
    that accepts jobs. If no queue exists yet (for example an IPP-USB MFP such
    as the HP DeskJet 2900 series that was registered late), re-run the local
    registration helper once and look again.
    """
    if printer:
        return printer
    for attempt in range(2):
        destination = _default_destination()
        if destination:
            return destination
        queues = _accepting_queues()
        if queues:
            chosen = queues[0]
            _run(["lpadmin", "-d", chosen], timeout=15)
            return chosen
        if attempt == 0:
            _register_usb_peripherals()
    return None


def _job_outcome(job_id: str) -> tuple[bool, str]:
    """Wait briefly for a submitted job to leave the queue.

    lp exits 0 as soon as CUPS accepts the job, even if the printer is missing
    or rejects it. Report a failure when the job is still queued with a
    printer error after JOB_WAIT_SECONDS.
    """
    import time

    deadline = time.monotonic() + JOB_WAIT_SECONDS
    last = ""
    while time.monotonic() < deadline:
        pending = _run(["lpstat", "-o", job_id], timeout=10)
        if pending is not None and job_id not in (pending.stdout or ""):
            done = _run(["lpstat", "-W", "completed", "-o", job_id], timeout=10)
            if done is not None and job_id in (done.stdout or ""):
                return True, f"printed ({job_id})"
            # Job left the active queue; treat as completed unless cancelled.
            return True, f"submitted ({job_id})"
        printer = job_id.rsplit("-", 1)[0]
        state = _run(["lpstat", "-p", printer, "-l"], timeout=10)
        if state is not None:
            last = " ".join((state.stdout or "").split())
        time.sleep(1)
    detail = f"print job {job_id} is still queued after {JOB_WAIT_SECONDS} seconds"
    if last:
        detail += f": {last}"
    return False, detail


def emit_receipt(text: str, output_path: str | Path, *, printer: str | None = None) -> dict[str, Any]:
    """Write a receipt and send it to CUPS when ``lp`` is available."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    printed = False
    detail = "preview only; CUPS lp not available"
    destination = None
    if shutil.which("lp"):
        if printer and printer.startswith("-"):
            return {
                "path": str(path),
                "printed": False,
                "detail": "refusing unsafe printer name",
                "preview": text,
            }
        destination = resolve_destination(printer) if shutil.which("lpstat") else printer
        if destination is None and shutil.which("lpstat"):
            return {
                "path": str(path),
                "printed": False,
                "detail": (
                    "no CUPS printer queue is available; check that the USB printer "
                    "is connected and powered on"
                ),
                "preview": text,
            }
        command = ["lp"]
        if destination:
            if destination.startswith("-"):
                return {
                    "path": str(path),
                    "printed": False,
                    "detail": "refusing unsafe printer name",
                    "preview": text,
                }
            command.extend(["-d", destination])
        command.extend(["--", str(path)])
        result = _run(command, timeout=PRINT_TIMEOUT)
        if result is None:
            return {
                "path": str(path),
                "printed": False,
                "detail": "lp timed out",
                "preview": text,
            }
        printed = result.returncode == 0
        detail = result.stdout.strip() or result.stderr.strip() or ("printed" if printed else "lp failed")
        if printed:
            job_id = ""
            words = (result.stdout or "").split()
            if "is" in words:
                index = words.index("is")
                if index + 1 < len(words):
                    job_id = words[index + 1]
            if job_id and shutil.which("lpstat"):
                printed, detail = _job_outcome(job_id)
    return {
        "path": str(path),
        "printed": printed,
        "detail": detail,
        "destination": destination,
        "preview": text,
    }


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
