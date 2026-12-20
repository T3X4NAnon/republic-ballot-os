"""Boot-time OS SquashFS hash self-verification.

At ISO build time, build-iso.sh computes the SHA-256 and SHA3-256 digests of
filesystem.squashfs and embeds the expected manifest in both the initramfs
(/etc/rbo/expected-squashfs.json) and the live medium
(/live/squashfs-manifest.json).

At boot, rbo-os-verify.service runs this module before the kiosk starts.
Any hash mismatch halts kiosk startup and records the failure in
/run/rbo-os-verify.json. On success, the live-computed hashes are exposed
in the kiosk status strip and printed on the witnessed Opening Zero Tape so
poll workers can compare them against the published release manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from crypto.audit_log import utc_now

DEFAULT_MANIFEST_PATHS = (
    Path("/etc/rbo/expected-squashfs.json"),
    Path("/run/live/medium/live/squashfs-manifest.json"),
    Path("/lib/live/mount/medium/live/squashfs-manifest.json"),
)
DEFAULT_SQUASHFS_PATHS = (
    Path("/run/live/medium/live/filesystem.squashfs"),
    Path("/lib/live/mount/medium/live/filesystem.squashfs"),
)
DEFAULT_STATUS_PATH = Path("/run/rbo-os-verify.json")
LIVE_MEDIUM_PATH = Path("/run/live/medium")
CHUNK_SIZE = 1024 * 1024
_DEV_OVERRIDE_OPT_IN = {"1", "true", "yes"}


def compute_file_hashes(path: Path) -> dict[str, Any]:
    """Stream a file and return its byte size, SHA-256, and SHA3-256 hex digests."""
    h256 = hashlib.sha256()
    h3 = hashlib.sha3_256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            h256.update(chunk)
            h3.update(chunk)
    return {
        "bytes": total,
        "sha256": h256.hexdigest(),
        "sha3_256": h3.hexdigest(),
    }


def verify_squashfs(
    squashfs_path: Path,
    expected_manifest: dict[str, Any],
) -> dict[str, Any]:
    """Verify a SquashFS image against an expected SHA-256 and SHA3-256 manifest."""
    expected_sha256 = str(expected_manifest.get("sha256") or "").strip().lower()
    expected_sha3_256 = str(expected_manifest.get("sha3_256") or "").strip().lower()
    expected_bytes = expected_manifest.get("bytes")
    version = str(expected_manifest.get("version") or "0.1.3")

    if len(expected_sha256) != 64 or len(expected_sha3_256) != 64:
        return {
            "ok": False,
            "status": "invalid-manifest",
            "version": version,
            "squashfs_path": str(squashfs_path),
            "detail": "Expected SquashFS manifest is missing valid 64-char SHA-256 or SHA3-256 hashes.",
            "verified_at": utc_now(),
        }

    if not squashfs_path.is_file():
        return {
            "ok": False,
            "status": "missing-squashfs",
            "version": version,
            "squashfs_path": str(squashfs_path),
            "expected_sha256": expected_sha256,
            "expected_sha3_256": expected_sha3_256,
            "detail": f"Live SquashFS image not found at {squashfs_path}.",
            "verified_at": utc_now(),
        }

    computed = compute_file_hashes(squashfs_path)
    sha256_ok = hmac.compare_digest(computed["sha256"], expected_sha256)
    sha3_ok = hmac.compare_digest(computed["sha3_256"], expected_sha3_256)
    size_ok = expected_bytes is None or int(expected_bytes) == computed["bytes"]
    ok = sha256_ok and sha3_ok and size_ok

    return {
        "ok": ok,
        "status": "verified" if ok else "mismatch",
        "version": version,
        "squashfs_path": str(squashfs_path),
        "bytes": computed["bytes"],
        "expected_bytes": expected_bytes,
        "computed_sha256": computed["sha256"],
        "computed_sha3_256": computed["sha3_256"],
        "expected_sha256": expected_sha256,
        "expected_sha3_256": expected_sha3_256,
        "verified_at": utc_now(),
        "detail": (
            "Boot-time OS SquashFS SHA-256 and SHA3-256 hashes match the embedded build manifest."
            if ok
            else "CRITICAL: OS SquashFS hash mismatch detected at boot. Kiosk startup halted."
        ),
    }


def _load_manifest(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def run_boot_verification(
    *,
    manifest_paths: tuple[Path, ...] = DEFAULT_MANIFEST_PATHS,
    squashfs_paths: tuple[Path, ...] = DEFAULT_SQUASHFS_PATHS,
    status_path: Path = DEFAULT_STATUS_PATH,
) -> dict[str, Any]:
    """Locate the live SquashFS and manifest, verify hashes, and record status."""
    found_manifests: list[tuple[Path, dict[str, Any]]] = []
    for mpath in manifest_paths:
        if mpath.is_file():
            try:
                found_manifests.append((mpath, _load_manifest(mpath)))
            except Exception as exc:
                result = {
                    "ok": False,
                    "status": "invalid-manifest",
                    "manifest_path": str(mpath),
                    "detail": f"Could not parse expected SquashFS manifest {mpath}: {exc}",
                    "verified_at": utc_now(),
                }
                _write_status(status_path, result)
                return result

    if not found_manifests:
        result = {
            "ok": False,
            "status": "missing-manifest",
            "detail": "Expected SquashFS hash manifest not found in initramfs or live medium.",
            "verified_at": utc_now(),
        }
        _write_status(status_path, result)
        return result

    primary_path, primary_manifest = found_manifests[0]
    for other_path, other_manifest in found_manifests[1:]:
        if (
            str(other_manifest.get("sha256") or "").lower()
            != str(primary_manifest.get("sha256") or "").lower()
            or str(other_manifest.get("sha3_256") or "").lower()
            != str(primary_manifest.get("sha3_256") or "").lower()
        ):
            result = {
                "ok": False,
                "status": "manifest-mismatch",
                "detail": f"Manifest disagreement between {primary_path} and {other_path}.",
                "verified_at": utc_now(),
            }
            _write_status(status_path, result)
            return result

    squashfs_path = next((p for p in squashfs_paths if p.is_file()), squashfs_paths[0])
    result = verify_squashfs(squashfs_path, primary_manifest)
    result["manifest_path"] = str(primary_path)
    _write_status(status_path, result)
    return result


def is_live_boot(live_medium_path: Path | None = None) -> bool:
    """Return True when this process is running from a live-booted ISO."""
    target = live_medium_path if live_medium_path is not None else LIVE_MEDIUM_PATH
    try:
        return target.exists()
    except OSError:
        return False


def _dev_overrides_allowed() -> bool:
    return os.environ.get("RBO_ALLOW_DEV_OVERRIDES", "").strip().lower() in _DEV_OVERRIDE_OPT_IN


def _missing_status(*, live: bool, require_verified: bool) -> dict[str, Any]:
    if live or require_verified:
        return {
            "ok": False,
            "status": "missing-status",
            "computed_sha256": None,
            "computed_sha3_256": None,
            "detail": (
                "Boot-time OS verification status is missing. "
                "Live ISO boots fail closed until /run/rbo-os-verify.json is present."
            ),
        }
    return {
        "ok": True,
        "status": "not-booted-live",
        "computed_sha256": None,
        "computed_sha3_256": None,
        "dev_mode": True,
        "detail": (
            "Development/test host is not running a live ISO; "
            "SquashFS verification runs automatically on the booted image."
        ),
    }


def _write_status(status_path: Path, payload: dict[str, Any]) -> None:
    status_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=str(status_path.parent),
            prefix=".rbo-os-verify.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, status_path)
        tmp_path = None
        dir_fd = os.open(str(status_path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def read_os_verification_status(
    status_path: Path | None = None,
    *,
    require_verified: bool = False,
) -> dict[str, Any]:
    """Read the boot-time verification result for the kiosk UI and Zero Tape.

    On a live-booted ISO (``/run/live/medium`` present) the status is read only
    from ``/run/rbo-os-verify.json``. ``RBO_OS_VERIFY_STATUS`` is ignored.
    The environment override is honored only on a non-live host when
    ``RBO_ALLOW_DEV_OVERRIDES=1``, or when a caller (including tests) passes
    ``status_path`` explicitly.
    """
    live = is_live_boot()
    target = status_path
    if target is None:
        env = os.environ.get("RBO_OS_VERIFY_STATUS", "").strip()
        if env and not live and _dev_overrides_allowed():
            target = Path(env)
        else:
            target = DEFAULT_STATUS_PATH
    if not target.exists():
        return _missing_status(live=live, require_verified=require_verified or live)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("status file must contain a JSON object")
        return data
    except Exception as exc:
        return {
            "ok": False,
            "status": "error",
            "computed_sha256": None,
            "computed_sha3_256": None,
            "detail": f"Could not read boot verification status {target}: {exc}",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Republic Ballot OS boot-time SquashFS hash verifier")
    parser.add_argument("--squashfs", type=Path, default=None, help="Explicit path to filesystem.squashfs")
    parser.add_argument("--manifest", type=Path, default=None, help="Explicit path to expected manifest JSON")
    parser.add_argument("--status-out", type=Path, default=DEFAULT_STATUS_PATH, help="Where to write JSON status")
    args = parser.parse_args(argv)

    manifest_paths = (args.manifest,) if args.manifest else DEFAULT_MANIFEST_PATHS
    squashfs_paths = (args.squashfs,) if args.squashfs else DEFAULT_SQUASHFS_PATHS
    result = run_boot_verification(
        manifest_paths=manifest_paths,
        squashfs_paths=squashfs_paths,
        status_path=args.status_out,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
