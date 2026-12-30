"""Safe first-boot RBO_DATA auto-provisioning for the single USB stick (16 GB minimum; 32 GB optional).

Republic Ballot OS uses ONE single USB stick (16 GB minimum; 32 GB optional) only. The OS and the
RBO_DATA partition live on that same physical stick, so there is no second
USB stick that could be used as an injection surface.

Policy:
1. RBO_DATA is accepted only when it is a partition of the exact physical USB
   drive that booted Republic Ballot OS.
2. Any RBO_DATA partition or volume on any other USB stick, internal disk, or
   block device is ignored and never mounted; the refusal is logged.
3. If the boot USB drive has no RBO_DATA partition, locate that writable USB
   boot drive (TRAN=usb, RO=0, RBO_* boot label) and append a new Linux
   partition in its unallocated trailing space without modifying any existing
   OS or EFI partition, then format it ext4 with label RBO_DATA. Internal
   disks (SATA, NVMe, SAS, ATA, virtio) and other USB drives are never touched.
4. When auto-provisioning is disabled, resolve and validate an existing
   RBO_DATA partition on the boot USB stick only. Never run sfdisk or mkfs.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

LABEL = "RBO_DATA"
MIN_FREE_BYTES = 256 * 1024 * 1024  # 256 MiB minimum unallocated space
BOOT_LABEL_PREFIXES = ("RBO_", "REPUBLIC_BALLOT")
ALLOWED_TRANSPORTS = {"usb"}


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return False


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _iter_devices(nodes: list[dict[str, Any]], parent_disk: str | None = None):
    for node in nodes:
        node_type = str(node.get("type") or "").lower()
        path = str(node.get("path") or "")
        current_disk = path if node_type == "disk" else parent_disk
        yield node, current_disk
        children = node.get("children") or []
        if isinstance(children, list):
            yield from _iter_devices(children, current_disk)


def _has_rbo_boot_signature(disk: dict[str, Any]) -> bool:
    labels: list[str] = []
    disk_label = str(disk.get("label") or "").upper()
    if disk_label:
        labels.append(disk_label)
    for child, _ in _iter_devices(disk.get("children") or [], disk.get("path")):
        lbl = str(child.get("label") or "").upper()
        if lbl:
            labels.append(lbl)
    for lbl in labels:
        if lbl == LABEL:
            continue
        if any(lbl.startswith(prefix) for prefix in BOOT_LABEL_PREFIXES):
            return True
    return False


def _disk_nodes(lsblk_data: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        disk
        for disk in (lsblk_data.get("blockdevices") or [])
        if str(disk.get("type") or "").lower() == "disk"
    ]


def find_disk_node(lsblk_data: dict[str, Any], disk_path: str | None) -> dict[str, Any] | None:
    if not disk_path:
        return None
    for disk in _disk_nodes(lsblk_data):
        if str(disk.get("path") or "") == disk_path:
            return disk
    return None


def boot_disk_is_eligible(disk: dict[str, Any] | None) -> bool:
    """Return True only for a writable USB disk that carries the RBO boot signature."""
    if not disk:
        return False
    if str(disk.get("type") or "").lower() != "disk":
        return False
    path = str(disk.get("path") or "")
    if not path.startswith("/dev/"):
        return False
    if str(disk.get("tran") or "").strip().lower() not in ALLOWED_TRANSPORTS:
        return False
    if _as_bool(disk.get("ro")):
        return False
    return _has_rbo_boot_signature(disk)


def classify_rbo_data(
    lsblk_data: dict[str, Any],
    *,
    boot_disk: str | None,
) -> tuple[str | None, list[str]]:
    """Split RBO_DATA volumes into the boot USB drive's own partition and rejected others.

    Returns (accepted_partition_on_boot_disk, rejected_devices_on_other_disks).
    When the boot disk cannot be identified, every RBO_DATA volume is rejected.
    """
    devices = lsblk_data.get("blockdevices") or []
    accepted: str | None = None
    rejected: list[str] = []
    for node, parent_disk in _iter_devices(devices):
        if str(node.get("label") or "") != LABEL:
            continue
        path = str(node.get("path") or "")
        if not path.startswith("/dev/"):
            continue
        node_type = str(node.get("type") or "").lower()
        if boot_disk and node_type == "part" and parent_disk == boot_disk:
            if accepted is None:
                accepted = path
            continue
        rejected.append(path)
    return accepted, rejected


def find_existing_rbo_data(
    lsblk_data: dict[str, Any],
    *,
    boot_disk: str | None = None,
) -> str | None:
    """Return the RBO_DATA partition on the boot USB drive, or None.

    RBO_DATA volumes on any other device are never returned.
    """
    accepted, _ = classify_rbo_data(lsblk_data, boot_disk=boot_disk)
    return accepted


def detect_boot_disk(lsblk_data: dict[str, Any], medium_source: str | None = None) -> str | None:
    """Resolve the physical disk path of the Republic Ballot OS live boot medium.

    The resolved disk must be a writable USB device (TRAN=usb, RO=0) that
    carries a verified Republic Ballot OS boot signature. A medium_source
    that points at any other disk is rejected.
    """
    devices = lsblk_data.get("blockdevices") or []
    if medium_source:
        resolved_disk: str | None = None
        for node, parent_disk in _iter_devices(devices):
            if str(node.get("path") or "") != medium_source:
                continue
            node_type = str(node.get("type") or "").lower()
            if node_type == "disk":
                resolved_disk = str(node.get("path") or "") or None
            else:
                resolved_disk = parent_disk
            break
        disk = find_disk_node(lsblk_data, resolved_disk)
        if not boot_disk_is_eligible(disk):
            return None
        return resolved_disk
    matches = [
        str(disk.get("path") or "")
        for disk in devices
        if boot_disk_is_eligible(disk)
    ]
    # Exactly one Republic Ballot OS USB boot drive must be identifiable.
    if len(matches) == 1:
        return matches[0] or None
    return None


def select_provisionable_boot_usb(
    lsblk_data: dict[str, Any],
    *,
    boot_disk_hint: str | None = None,
    min_free_bytes: int = MIN_FREE_BYTES,
) -> dict[str, Any] | None:
    """Return the safe, writable USB boot disk eligible for RBO_DATA creation, or None."""
    devices = lsblk_data.get("blockdevices") or []
    for disk in devices:
        if str(disk.get("type") or "").lower() != "disk":
            continue
        path = str(disk.get("path") or "")
        if not path.startswith("/dev/"):
            continue
        tran = str(disk.get("tran") or "").strip().lower()
        if tran not in ALLOWED_TRANSPORTS:
            continue
        if _as_bool(disk.get("ro")):
            continue

        # Must be the exact physical USB drive that booted Republic Ballot OS,
        # and must carry the Republic Ballot OS boot signature.
        if boot_disk_hint is None or path != boot_disk_hint:
            continue
        if not _has_rbo_boot_signature(disk):
            continue

        # Idempotency: never create a second RBO_DATA partition on this disk.
        children = disk.get("children") or []
        if any(str(child.get("label") or "") == LABEL for child, _ in _iter_devices(children, path)):
            return None

        disk_size = _as_int(disk.get("size"))
        used_bytes = sum(_as_int(c.get("size")) for c in children if str(c.get("type") or "").lower() == "part")
        free_bytes = max(0, disk_size - used_bytes)
        if free_bytes < min_free_bytes:
            continue

        return {
            "disk": path,
            "size_bytes": disk_size,
            "estimated_free_bytes": free_bytes,
            "existing_partitions": [
                str(c.get("path") or "")
                for c in children
                if str(c.get("type") or "").lower() == "part" and str(c.get("path") or "").startswith("/dev/")
            ],
        }
    return None


def _read_sysfs_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _canonical_sysfs_path(disk_name: str) -> str:
    sysfs = Path("/sys/block") / disk_name
    try:
        if sysfs.exists():
            return str(sysfs.resolve())
    except OSError:
        pass
    return str(sysfs)


def capture_disk_identity(lsblk_data: dict[str, Any], disk_path: str) -> dict[str, str] | None:
    """Capture immutable hardware identity for a boot disk before partitioning."""
    node = find_disk_node(lsblk_data, disk_path)
    if node is None:
        return None
    name = _as_str(node.get("name")) or Path(disk_path).name
    sysfs = _canonical_sysfs_path(name)
    wwn = _as_str(node.get("wwn"))
    serial = _as_str(node.get("serial"))
    if not wwn:
        wwn = _read_sysfs_text(Path("/sys/block") / name / "wwid") or _read_sysfs_text(
            Path("/sys/block") / name / "device" / "wwid"
        )
    if not serial:
        serial = _read_sysfs_text(Path("/sys/block") / name / "device" / "serial")
    return {
        "path": disk_path,
        "name": name,
        "sysfs": sysfs,
        "wwn": wwn,
        "serial": serial,
        "tran": _as_str(node.get("tran")).lower(),
        "ro": "1" if _as_bool(node.get("ro")) else "0",
    }


def disk_identities_match(pinned: dict[str, str], current: dict[str, str]) -> bool:
    """Return True when the re-read disk is the same hardware that was pinned."""
    if pinned.get("path") != current.get("path"):
        return False
    if pinned.get("name") != current.get("name"):
        return False
    if pinned.get("sysfs") and current.get("sysfs") and pinned["sysfs"] != current["sysfs"]:
        return False
    if pinned.get("wwn") and pinned.get("wwn") != current.get("wwn"):
        return False
    if pinned.get("serial") and pinned.get("serial") != current.get("serial"):
        return False
    return True


def verify_pinned_boot_disk(pinned: dict[str, str], lsblk_data: dict[str, Any]) -> dict[str, Any]:
    """Re-verify the pinned boot disk after partition settle and before mkfs."""
    disk_path = pinned["path"]
    node = find_disk_node(lsblk_data, disk_path)
    if node is None:
        raise RuntimeError(
            f"pinned boot disk {disk_path} disappeared after udevadm settle; refusing mkfs.ext4"
        )
    tran = _as_str(node.get("tran")).lower()
    if tran != "usb":
        raise RuntimeError(
            f"pinned boot disk {disk_path} is no longer TRAN=usb after udevadm settle; refusing mkfs.ext4"
        )
    if _as_bool(node.get("ro")):
        raise RuntimeError(
            f"pinned boot disk {disk_path} became read-only after udevadm settle; refusing mkfs.ext4"
        )
    current = capture_disk_identity(lsblk_data, disk_path)
    if current is None or not disk_identities_match(pinned, current):
        raise RuntimeError(
            f"boot disk hardware identity changed after udevadm settle for {disk_path}; refusing mkfs.ext4"
        )
    return node


def partition_parent_disk(lsblk_data: dict[str, Any], partition_path: str) -> str | None:
    for node, parent_disk in _iter_devices(lsblk_data.get("blockdevices") or []):
        if str(node.get("path") or "") == partition_path:
            return parent_disk
    return None


def _run(cmd: list[str], *, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
    )


def _read_lsblk() -> dict[str, Any]:
    proc = _run([
        "lsblk",
        "-J",
        "-b",
        "-o",
        "NAME,PATH,TYPE,TRAN,RM,HOTPLUG,RO,SIZE,FSTYPE,LABEL,PKNAME,SERIAL,WWN",
    ])
    return json.loads(proc.stdout)


def _is_block_device(path: str) -> bool:
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False


def _detect_live_medium_source() -> str | None:
    """Return the block device holding the live medium, or None.

    With the toram boot option the live medium is copied into RAM, and
    /run/live/medium is a tmpfs whose findmnt SOURCE is "/dev/shm". That is
    not a block device, so it must not be treated as the boot medium source:
    doing so made detect_boot_disk() fail to identify the boot USB and skip
    RBO_DATA auto-provisioning. When no block-device source is found, return
    None so the caller falls back to the single eligible RBO USB boot drive.
    """
    for mp in ("/run/live/medium", "/lib/live/mount/medium"):
        proc = _run(["findmnt", "-n", "-o", "SOURCE", "--target", mp], check=False)
        src = proc.stdout.strip()
        if proc.returncode == 0 and src.startswith("/dev/") and _is_block_device(src):
            return src
    return None


def _log_rejected_rbo_data(rejected: list[str], boot_disk: str | None) -> None:
    for other in rejected:
        print(
            f"rbo_provision: refusing RBO_DATA device {other}: Republic Ballot OS uses one "
            f"single USB stick only, and {other} is not a partition of the boot USB drive "
            f"{boot_disk or '(unidentified)'}. It will not be mounted.",
            file=sys.stderr,
        )


LINUX_FS_TYPE_GUID = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
PARTITION_WAIT_SECONDS = 30


def _partition_paths(lsblk_data: dict[str, Any], disk: str) -> list[str]:
    paths: list[str] = []
    for node, parent in _iter_devices(lsblk_data.get("blockdevices") or []):
        if parent == disk and str(node.get("type") or "").lower() == "part":
            p = str(node.get("path") or "")
            if p.startswith("/dev/"):
                paths.append(p)
    return paths


def _reload_partition_table(disk: str) -> None:
    """Ask the kernel to re-read the partition table of the boot USB drive.

    The live image ships sfdisk, blockdev and partx (util-linux) but not
    partprobe (parted). On the USB stick the kernel sometimes still reports the
    old partition list right after sfdisk writes the new table, so callers
    repeat this until the expected partition node shows up.
    """
    try:
        _run(["sync"], check=False)
    except OSError:
        pass
    if shutil.which("blockdev"):
        _run(["blockdev", "--flushbufs", disk], check=False)
        _run(["blockdev", "--rereadpt", disk], check=False)
    if shutil.which("partx"):
        _run(["partx", "-u", disk], check=False)
    elif not shutil.which("blockdev"):
        if shutil.which("partprobe"):
            _run(["partprobe", disk], check=False)
        else:
            _run(["sfdisk", "--reread", disk], check=False)
    if shutil.which("udevadm"):
        _run(["udevadm", "settle", "--timeout=10"], check=False)


def _wait_for_partition(disk: str, wanted: str | None, before_parts: set[str] | None) -> tuple[dict[str, Any], list[str]]:
    """Reload the partition table until the wanted (or a new) partition appears.

    Returns the latest lsblk data and the list of matching partition paths.
    """
    deadline = time.monotonic() + PARTITION_WAIT_SECONDS
    while True:
        _reload_partition_table(disk)
        data = _read_lsblk()
        parts = _partition_paths(data, disk)
        if wanted is not None:
            found = [p for p in parts if p == wanted]
        else:
            found = [p for p in parts if p not in (before_parts or set())]
        if found or time.monotonic() >= deadline:
            return data, found
        time.sleep(1)


def _gpt_partitions(disk: str) -> list[dict[str, Any]]:
    """Read the GPT entries straight from the disk (works even if the kernel has not registered them)."""
    try:
        proc = _run(["sfdisk", "--json", disk], check=False)
        table = json.loads(proc.stdout or "{}").get("partitiontable") or {}
    except (OSError, ValueError):
        return []
    if str(table.get("label") or "").lower() != "gpt":
        return []
    parts = table.get("partitions") or []
    return [p for p in parts if isinstance(p, dict)]


def _find_unformatted_data_partition(disk: str) -> str | None:
    """Return a trailing, blank Linux partition left by an interrupted first boot, or None.

    Only the last GPT entry qualifies, and only when it is an unnamed Linux
    filesystem partition in the space after the boot partitions. The caller
    still checks that the partition carries no filesystem signature.
    """
    parts = _gpt_partitions(disk)
    if len(parts) < 2:
        return None
    last = parts[-1]
    node = str(last.get("node") or "")
    if not node.startswith("/dev/"):
        return None
    if str(last.get("type") or "").upper() != LINUX_FS_TYPE_GUID:
        return None
    if str(last.get("name") or "").strip():
        return None
    try:
        start = int(last.get("start") or 0)
        size = int(last.get("size") or 0)
        prev_end = max(int(p.get("start") or 0) + int(p.get("size") or 0) for p in parts[:-1])
    except (TypeError, ValueError):
        return None
    if start < prev_end:
        return None
    if size * 512 < MIN_FREE_BYTES:
        return None
    return node


def _partition_is_blank(part: str) -> bool:
    """True only when wipefs finds no filesystem, RAID or other signature on the partition."""
    if not shutil.which("wipefs"):
        return False
    try:
        proc = _run(["wipefs", "--no-act", "--noheadings", "--output", "TYPE", part], check=False)
    except OSError:
        return False
    if proc.returncode != 0:
        return False
    if proc.stdout.strip():
        return False
    try:
        probe = _run(["blkid", "-p", "-o", "value", "-s", "TYPE", part], check=False)
    except OSError:
        return False
    return not probe.stdout.strip()



def _recover_unformatted_data_partition(
    lsblk_data: dict[str, Any],
    boot_disk: str | None,
    *,
    dry_run: bool,
    pinned: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Format a blank trailing Linux partition on the boot USB as RBO_DATA.

    This finishes first-boot provisioning when an earlier boot created the
    partition but stopped before mkfs.ext4. Returns None when there is no such
    safe partition, so the caller keeps its normal answer.
    """
    if boot_disk is None:
        return None
    disk_node = find_disk_node(lsblk_data, boot_disk)
    if not boot_disk_is_eligible(disk_node):
        return None
    part = _find_unformatted_data_partition(boot_disk)
    if part is None:
        return None
    if pinned is None:
        pinned = capture_disk_identity(lsblk_data, boot_disk)
    if pinned is None or pinned.get("tran") != "usb" or pinned.get("ro") != "0":
        return None
    after_data, found = _wait_for_partition(boot_disk, part, None)
    if not found:
        return None
    verify_pinned_boot_disk(pinned, after_data)
    if partition_parent_disk(after_data, part) != pinned["path"]:
        return None
    node = None
    for n, _parent in _iter_devices(after_data.get("blockdevices") or []):
        if str(n.get("path") or "") == part:
            node = n
            break
    if node is None or str(node.get("label") or "") or str(node.get("fstype") or ""):
        return None
    if not _partition_is_blank(part):
        return None
    if dry_run:
        return {"action": "dry-run", "disk": boot_disk, "device": part}
    _run(["mkfs.ext4", "-F", "-L", LABEL, "-m", "1", part], check=True)
    if shutil.which("udevadm"):
        _run(["udevadm", "settle", "--timeout=10"], check=False)
    return {"action": "provisioned", "device": part, "disk": boot_disk}



def provision_rbo_data(*, dry_run: bool = False, allow_provision: bool = True) -> dict[str, Any]:
    """Ensure an RBO_DATA volume is available, provisioning the boot USB if safe."""
    lsblk_data = _read_lsblk()
    medium_src = _detect_live_medium_source()
    boot_disk = detect_boot_disk(lsblk_data, medium_source=medium_src)

    accepted, rejected = classify_rbo_data(lsblk_data, boot_disk=boot_disk)
    _log_rejected_rbo_data(rejected, boot_disk)

    if accepted:
        return {
            "action": "existing",
            "device": accepted,
            "boot_disk": boot_disk,
            "rejected": rejected,
        }

    if not allow_provision:
        return {
            "action": "none",
            "device": None,
            "boot_disk": boot_disk,
            "rejected": rejected,
            "reason": "auto-provisioning is disabled; no existing RBO_DATA partition on the boot USB drive",
        }

    if boot_disk is None:
        return {
            "action": "none",
            "device": None,
            "boot_disk": None,
            "rejected": rejected,
            "reason": "the Republic Ballot OS boot USB drive could not be identified",
        }

    candidate = select_provisionable_boot_usb(lsblk_data, boot_disk_hint=boot_disk)
    if candidate is None:
        recovered = _recover_unformatted_data_partition(lsblk_data, boot_disk, dry_run=dry_run)
        if recovered is not None:
            return recovered
        return {
            "action": "none",
            "device": None,
            "boot_disk": boot_disk,
            "rejected": rejected,
            "reason": "the writable Republic Ballot OS boot USB drive has insufficient unallocated space",
        }

    disk = candidate["disk"]
    before_parts = set(candidate["existing_partitions"])
    if dry_run:
        return {"action": "dry-run", "disk": disk, "estimated_free_bytes": candidate["estimated_free_bytes"]}

    pinned = capture_disk_identity(lsblk_data, disk)
    if pinned is None:
        raise RuntimeError(f"could not capture hardware identity for boot disk {disk}")
    if pinned.get("tran") != "usb" or pinned.get("ro") != "0":
        raise RuntimeError(f"boot disk {disk} is not a writable USB device; refusing to provision")

    pending = _find_unformatted_data_partition(disk)
    if pending is not None:
        recovered = _recover_unformatted_data_partition(
            lsblk_data, boot_disk, dry_run=dry_run, pinned=pinned
        )
        if recovered is not None:
            return recovered

    # Relocate backup GPT header if the hybrid ISO was written to a larger USB stick.
    _run(["sfdisk", "--relocate", "gpt-bak-std", disk], check=False)
    # Append a single Linux filesystem partition in the trailing unallocated space.
    _run(["sfdisk", "--append", "--no-reread", disk], input_text=",+,L\n", check=True)
    # Ask the kernel to re-read the partition table so the new partition
    # appears, retrying for a short while: right after sfdisk writes the table
    # on the USB stick the kernel can still report only the old partitions.
    after_data, new_parts = _wait_for_partition(disk, None, before_parts)
    verify_pinned_boot_disk(pinned, after_data)

    if len(new_parts) != 1:
        raise RuntimeError(f"expected exactly 1 new partition on {disk}, found {new_parts}")

    new_part = new_parts[0]
    parent = partition_parent_disk(after_data, new_part)
    if parent != disk or parent != pinned["path"]:
        raise RuntimeError(
            f"new partition {new_part} is not on the pinned boot disk {pinned['path']}; refusing mkfs.ext4"
        )
    _run(["mkfs.ext4", "-F", "-L", LABEL, "-m", "1", new_part], check=True)
    _run(["udevadm", "settle", "--timeout=10"], check=False)
    return {"action": "provisioned", "device": new_part, "disk": disk}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe RBO_DATA first-boot auto-provisioner")
    parser.add_argument("--dry-run", action="store_true", help="Inspect only; do not modify disks")
    parser.add_argument(
        "--no-provision",
        action="store_true",
        help="Resolve an existing RBO_DATA partition on the boot USB stick only; never run sfdisk or mkfs",
    )
    parser.add_argument("--print-device", action="store_true", help="Print resolved device path only")
    args = parser.parse_args(argv)

    try:
        result = provision_rbo_data(dry_run=args.dry_run, allow_provision=not args.no_provision)
    except Exception as exc:
        if args.print_device:
            print(f"rbo_provision error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"action": "error", "error": str(exc)}))
        return 1

    if args.print_device:
        if result.get("device"):
            print(result["device"])
        return 0
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
