"""Air-gapped precinct clock helpers for Republic Ballot OS.

The live image has no network, NTP, GPS, or RF time source. Poll workers
confirm or correct the motherboard clock on screen. Event order uses a
kernel monotonic clock so a later wall-clock change cannot rewrite history.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

# Build-baked sanity floor: 2026-01-01T00:00:00Z. Runtime environment
# variables must not move CLOCK_OUT_OF_WINDOW detection.
BUILD_SANITY_FLOOR_EPOCH = 1767225600
SANITY_WINDOW = timedelta(days=5 * 365)
CLOCK_SEAL_NAME = "clock_seal.json"
CLOCK_SEAL_KEY_NAME = "clock_seal.key"
CLOCK_SEAL_FORMAT = "republic-ballot-os-clock-seal"

_wall_clock: Callable[[], datetime] | None = None
_set_clock_impl: Callable[[datetime], dict[str, Any]] | None = None


def set_wall_clock_for_tests(provider: Callable[[], datetime] | None) -> None:
    """Override wall-clock reads in unit tests. Production never calls this."""
    global _wall_clock
    _wall_clock = provider


def set_clock_adjuster_for_tests(adjuster: Callable[[datetime], dict[str, Any]] | None) -> None:
    """Override hardware clock writes in unit tests."""
    global _set_clock_impl
    _set_clock_impl = adjuster


def monotonic_ns() -> int:
    """Return kernel CLOCK_MONOTONIC nanoseconds since an unspecified boot origin."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def wall_now() -> datetime:
    if _wall_clock is not None:
        current = _wall_clock()
        if current.tzinfo is None:
            return current.replace(tzinfo=timezone.utc)
        return current.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def local_timezone():
    return datetime.now().astimezone().tzinfo


def local_now() -> datetime:
    return wall_now().astimezone(local_timezone())


def local_timezone_label(moment: datetime | None = None) -> str:
    stamp = moment if moment is not None else local_now()
    label = stamp.tzname() or stamp.strftime("%Z") or "local time"
    offset = stamp.strftime("%z")
    if offset in {"+0000", "-0000", ""}:
        return "UTC" if label in {"UTC", "local time", ""} else label
    pretty = f"UTC{offset[:3]}:{offset[3:]}"
    if label in {"UTC", "local time"}:
        return pretty
    return f"{label} ({pretty})"


def utc_now_iso() -> str:
    return wall_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value: str | None) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def plain_language_datetime(value: datetime | str | None = None) -> str:
    """Format a timestamp in local time the way a poll worker would read it aloud."""
    if value is None:
        moment = local_now()
    elif isinstance(value, str):
        parsed = parse_iso(value) or wall_now()
        moment = parsed.astimezone(local_timezone())
    else:
        aware = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        moment = aware.astimezone(local_timezone())
    hour = moment.strftime("%I").lstrip("0") or "12"
    return (
        f"{moment.strftime('%A')}, {moment.strftime('%B')} {moment.day}, {moment.year} "
        f"at {hour}:{moment.strftime('%M')} {moment.strftime('%p')} {local_timezone_label(moment)}"
    )


def local_clock_fields(value: datetime | str | None = None) -> dict[str, int | str]:
    if value is None:
        moment = local_now()
    elif isinstance(value, str):
        parsed = parse_iso(value) or wall_now()
        moment = parsed.astimezone(local_timezone())
    else:
        aware = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        moment = aware.astimezone(local_timezone())
    return {
        "year": moment.year,
        "month": moment.month,
        "day": moment.day,
        "hour": moment.hour,
        "minute": moment.minute,
        "timezone": local_timezone_label(moment),
    }


def sanity_floor() -> datetime:
    return datetime.fromtimestamp(BUILD_SANITY_FLOOR_EPOCH, tz=timezone.utc)


def sanity_ceiling() -> datetime:
    return sanity_floor() + SANITY_WINDOW


def _canonical_seal_bytes(payload: dict[str, Any]) -> bytes:
    body = {key: value for key, value in payload.items() if key != "mac_hex"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def clock_seal_mac(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _canonical_seal_bytes(payload), hashlib.sha3_256).hexdigest()


def load_clock_seal_key(root: Path, *, create: bool = False) -> bytes | None:
    path = root / CLOCK_SEAL_KEY_NAME
    if path.exists() or path.is_symlink():
        from crypto.durable import UnsafeFileError, read_secure_regular_file

        try:
            data = bytes.fromhex(read_secure_regular_file(path, secret=True).decode("utf-8").strip())
        except (ValueError, UnicodeDecodeError, UnsafeFileError):
            return None
        return data if len(data) >= 32 else None
    if not create:
        return None
    key = secrets.token_bytes(32)
    from crypto.durable import write_fsync

    write_fsync(path, key.hex() + "\n", mode=0o600)
    return key


def authenticate_clock_seal(root: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Return a verified clock seal, or a tamper/corruption reason."""
    seal_path = root / CLOCK_SEAL_NAME
    if not seal_path.exists() and not seal_path.is_symlink():
        return None, None
    from crypto.durable import UnsafeFileError, read_secure_regular_file

    try:
        payload = json.loads(read_secure_regular_file(seal_path, secret=True).decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, UnsafeFileError):
        return None, "clock seal is unreadable, unsafe, or corrupt"
    if not isinstance(payload, dict):
        return None, "clock seal is not a JSON object"
    key_path = root / CLOCK_SEAL_KEY_NAME
    if not key_path.exists() and not key_path.is_symlink():
        return None, "clock seal is unsigned"
    try:
        key = bytes.fromhex(read_secure_regular_file(key_path, secret=True).decode("utf-8").strip())
    except (ValueError, UnicodeDecodeError, UnsafeFileError):
        return None, "clock seal key is unsafe or corrupt"
    declared = str(payload.get("mac_hex") or "")
    expected = clock_seal_mac(key, payload)
    if not declared or not hmac.compare_digest(declared, expected):
        return None, "clock seal authentication failed"
    if payload.get("format") != CLOCK_SEAL_FORMAT:
        return None, "clock seal format is unexpected"
    return payload, None


def _verified_signed_timestamps(path: Path) -> list[str]:
    from crypto.verify_bundle import load_json_document, verify_bundle, verify_state

    try:
        document = load_json_document(path)
    except Exception:
        return []
    if path.name == "state.json":
        report = verify_state(document)
    else:
        report = verify_bundle(document)
    if not report.get("ok"):
        return []
    payload = document.get("payload") if isinstance(document, dict) else None
    if not isinstance(payload, dict):
        return []
    stamps = [str(payload.get("closed_at") or ""), str(payload.get("opened_at") or "")]
    for record in payload.get("audit_log") or []:
        if isinstance(record, dict):
            stamps.append(str(record.get("recorded_at") or ""))
    return [stamp for stamp in stamps if stamp]


def read_last_sealed_wall_time(data_root: str | Path | None) -> str | None:
    """Return the latest cryptographically verified sealed wall-clock time."""
    report = inspect_sealed_clock_sources(data_root)
    return report.get("last_wall_time")


def inspect_sealed_clock_sources(data_root: str | Path | None) -> dict[str, Any]:
    """Collect verified sealed times and any ignored tampered clock-seal files."""
    result: dict[str, Any] = {
        "last_wall_time": None,
        "seal_tamper": None,
        "ignored_unverified": [],
    }
    if data_root is None:
        return result
    root = Path(data_root)
    latest: datetime | None = None
    latest_text: str | None = None

    def consider(raw: str | None) -> None:
        nonlocal latest, latest_text
        parsed = parse_iso(raw)
        if parsed is None:
            return
        if latest is None or parsed > latest:
            latest = parsed
            latest_text = parsed.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    seal, tamper = authenticate_clock_seal(root)
    if tamper:
        result["seal_tamper"] = tamper
        result["ignored_unverified"].append(CLOCK_SEAL_NAME)
    elif isinstance(seal, dict):
        consider(str(seal.get("last_wall_time") or ""))

    if root.is_dir():
        for part in sorted(root.iterdir()):
            if not part.is_dir():
                continue
            for name in ("bundle.json", "precinct_bundle.json", "state.json"):
                path = part / name
                if not path.is_file():
                    continue
                stamps = _verified_signed_timestamps(path)
                if not stamps:
                    result["ignored_unverified"].append(str(path.relative_to(root)))
                    continue
                for stamp in stamps:
                    consider(stamp)
    result["last_wall_time"] = latest_text
    return result


def inspect_clock(data_root: str | Path | None = None) -> dict[str, Any]:
    """Compare the current wall clock with the build floor and last sealed time."""
    now = wall_now()
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    sources = inspect_sealed_clock_sources(data_root)
    last_sealed = sources.get("last_wall_time")
    last_dt = parse_iso(last_sealed)
    floor = sanity_floor()
    ceiling = sanity_ceiling()
    anomalies: list[dict[str, Any]] = []
    if last_dt is not None and now < last_dt:
        anomalies.append(
            {
                "event": "CLOCK_REGRESSION",
                "detail": (
                    "The computer clock is earlier than the last sealed election record. "
                    "The clock may have been set backward."
                ),
                "now": now_iso,
                "last_sealed_wall_time": last_sealed,
            }
        )
    if now < floor or now > ceiling:
        anomalies.append(
            {
                "event": "CLOCK_OUT_OF_WINDOW",
                "detail": (
                    "The computer clock is outside the expected election date window. "
                    "Two poll workers must review the date and time."
                ),
                "now": now_iso,
                "sanity_floor": floor.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                "sanity_ceiling": ceiling.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            }
        )
    return {
        "ok": not anomalies,
        "now": now_iso,
        "now_plain": plain_language_datetime(now),
        "now_local": local_clock_fields(now),
        "timezone": local_timezone_label(),
        "monotonic_ns": monotonic_ns(),
        "last_sealed_wall_time": last_sealed,
        "seal_tamper": sources.get("seal_tamper"),
        "ignored_unverified": sources.get("ignored_unverified") or [],
        "sanity_floor": floor.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "sanity_ceiling": ceiling.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "anomalies": anomalies,
        "needs_review": bool(anomalies),
    }


def apply_system_clock(target: datetime) -> dict[str, Any]:
    """Set the system clock and, where supported, the motherboard hardware clock."""
    if target.tzinfo is None:
        target = target.replace(tzinfo=local_timezone())
    target = target.astimezone(timezone.utc).replace(microsecond=0)
    if _set_clock_impl is not None:
        return _set_clock_impl(target)

    stamp = target.strftime("%Y-%m-%d %H:%M:%S")
    date_result = _run(["date", "-u", "-s", stamp])
    hardware_synced = False
    hardware_detail = "hardware clock tool not available"
    if shutil.which("hwclock"):
        hw_result = _run(["hwclock", "--systohc", "--utc", "--noadjfile"])
        hardware_synced = hw_result is not None and hw_result.returncode == 0
        hardware_detail = (
            "hardware clock updated"
            if hardware_synced
            else ((hw_result.stderr or hw_result.stdout or "hwclock failed").strip() if hw_result else "hwclock failed")
        )
    system_ok = date_result is not None and date_result.returncode == 0
    if not system_ok:
        # Fall back to a direct clock_settime when the date helper is unavailable.
        try:
            time.clock_settime(time.CLOCK_REALTIME, target.timestamp())
            system_ok = True
        except (AttributeError, OSError, PermissionError) as exc:
            detail = ""
            if date_result is not None:
                detail = (date_result.stderr or date_result.stdout or "").strip()
            raise RuntimeError(detail or f"could not set the system clock: {exc}") from exc
    return {
        "system_clock_set": system_ok,
        "hardware_clock_synced": hardware_synced,
        "hardware_detail": hardware_detail,
        "new_wall_time": target.isoformat().replace("+00:00", "Z"),
    }


def _run(command: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(command, check=False, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
