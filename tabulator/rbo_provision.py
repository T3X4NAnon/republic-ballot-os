"""Safe first-boot RBO_DATA auto-provisioning for the single 32 GB USB stick.

Republic Ballot OS uses ONE single 32 GB USB stick only. The OS and the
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
4. When auto-provisioning is disabled, only an existing RBO_DATA partition on
   the boot USB stick is returned. Disks are never partitioned or formatted.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

LABEL = "RBO_DATA"
MIN_FREE_BYTES = 256 * 1024 * 1024  # 256 MiB minimum unallocated space
BOOT_LABEL_PREFIXES = ("RBO_", "REPUBLIC_BALLOT")
ALLOWED_TRANSPORTS = {"usb"}
SYSFS_BLOCK = Path("/sys/block")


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


def _norm_id(value: Any) -> str:
    return str(value or "").strip()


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
    devices = lsblk_data.get("blockdevices") or []
    return [disk for disk in devices if str(disk.get("type") or "").lower() == "disk"]


def _disk_by_path(lsblk_data: dict[str, Any], path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    for disk in _disk_nodes(lsblk_data):
        if str(disk.get("path") or "") == path:
            return disk
    return None


def _canonical_sysfs_path(disk_name: str) -> str:
    """Return the canonical /sys/block/<name> path for a disk."""
    name = Path(str(disk_name or "")).name
    candidate = SYSFS_BLOCK / name
    try:
        if candidate.exists():
            return str(candidate.resolve())
    except OSError:
        pass
    return str(candidate)


def disk_hardware_identity(disk: dict[str, Any]) -> dict[str, Any]:
    """Capture immutable hardware identity fields for a boot disk."""
    path = str(disk.get("path") or "")
    name = str(disk.get("name") or Path(path).name)
    return {
        "path": path,
        "name": name,
        "serial": _norm_id(disk.get("serial")),
        "wwn": _norm_id(disk.get("wwn")),
        "sysfs": _canonical_sysfs_path(name),
        "tran": str(disk.get("tran") or "").strip().lower(),
        "ro": _as_bool(disk.get("ro")),
    }


def _boot_disk_is_eligible(disk: dict[str, Any] | None) -> bool:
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
    if not _has_rbo_boot_signature(disk):
        return False
    return True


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
    carries a verified Republic Ballot OS boot signature. These checks apply
    even when ``medium_source`` is supplied by the live-boot mount.
    """
    if medium_source:
        resolved: str | None = None
        for node, parent_disk in _iter_devices(lsblk_data.get("blockdevices") or []):
            if str(node.get("path") or "") != medium_source:
                continue
            node_type = str(node.get("type") or "").lower()
            resolved = parent_disk if node_type != "disk" else str(node.get("path") or "")
            break
        disk = _disk_by_path(lsblk_data, resolved)
        if not _boot_disk_is_eligible(disk):
            return None
        return str(disk.get("path") or "") or None

    matches = [
        str(disk.get("path") or "")
        for disk in _disk_nodes(lsblk_data)
        if _boot_disk_is_eligible(disk)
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


def _detect_live_medium_source() -> str | None:
    for mp in ("/run/live/medium", "/lib/live/mount/medium"):
        proc = _run(["findmnt", "-n", "-o", "SOURCE", "--target", mp], check=False)
        src = proc.stdout.strip()
        if proc.returncode == 0 and src.startswith("/dev/"):
            return src
    return None


def _refuse_rejected(rejected: list[str], boot_disk: str | None) -> None:
    for other in rejected:
        print(
            f"rbo_provision: refusing RBO_DATA device {other}: Republic Ballot OS uses one "
            f"single USB stick only, and {other} is not a partition of the boot USB drive "
            f"{boot_disk or '(unidentified)'}. It will not be mounted.",
            file=sys.stderr,
        )


def verify_pinned_boot_disk(
    lsblk_data: dict[str, Any],
    pinned: dict[str, Any],
    *,
    new_partition: str | None = None,
) -> dict[str, Any]:
    """Re-verify the pinned boot disk after partition settle and before mkfs.ext4."""
    disk = _disk_by_path(lsblk_data, str(pinned.get("path") or ""))
    if disk is None:
        raise RuntimeError(
            f"pinned boot disk {pinned.get('path')} disappeared after partition settle"
        )
    current = disk_hardware_identity(disk)
    if current["tran"] != "usb":
        raise RuntimeError(
            f"pinned boot disk {pinned.get('path')} is no longer TRAN=usb after partition settle"
        )
    if current["ro"]:
        raise RuntimeError(
            f"pinned boot disk {pinned.get('path')} became read-only after partition settle"
        )
    if current["sysfs"] != pinned.get("sysfs"):
        raise RuntimeError(
            f"pinned boot disk sysfs path changed after partition settle: "
            f"{pinned.get('sysfs')} -> {current['sysfs']}"
        )
    pinned_serial = _norm_id(pinned.get("serial"))
    pinned_wwn = _norm_id(pinned.get("wwn"))
    if pinned_serial and current["serial"] != pinned_serial:
        raise RuntimeError(
            f"pinned boot disk serial changed after partition settle: "
            f"{pinned_serial} -> {current['serial']}"
        )
    if pinned_wwn and current["wwn"] != pinned_wwn:
        raise RuntimeError(
            f"pinned boot disk WWN changed after partition settle: "
            f"{pinned_wwn} -> {current['wwn']}"
        )
    if not _has_rbo_boot_signature(disk):
        raise RuntimeError(
            f"pinned boot disk {pinned.get('path')} lost its Republic Ballot OS boot signature"
        )
    if new_partition:
        parent = None
        for node, parent_disk in _iter_devices(lsblk_data.get("blockdevices") or []):
            if str(node.get("path") or "") == new_partition:
                parent = parent_disk
                break
        if parent != pinned.get("path"):
            raise RuntimeError(
                f"new partition {new_partition} is not on the pinned boot disk {pinned.get('path')}"
            )
    return disk


def provision_rbo_data(*, dry_run: bool = False, no_provision: bool = False) -> dict[str, Any]:
    """Ensure an RBO_DATA volume is available, provisioning the boot USB if safe.

    When ``no_provision`` is true, only an existing RBO_DATA partition on the
    boot USB stick is returned. ``sfdisk`` and ``mkfs.ext4`` are never invoked.
    """
    lsblk_data = _read_lsblk()
    medium_src = _detect_live_medium_source()
    boot_disk = detect_boot_disk(lsblk_data, medium_source=medium_src)

    accepted, rejected = classify_rbo_data(lsblk_data, boot_disk=boot_disk)
    _refuse_rejected(rejected, boot_disk)

    if accepted:
        return {
            "action": "existing",
            "device": accepted,
            "boot_disk": boot_disk,
            "rejected": rejected,
        }

    if boot_disk is None:
        return {
            "action": "none",
            "device": None,
            "boot_disk": None,
            "rejected": rejected,
            "reason": "the Republic Ballot OS boot USB drive could not be identified",
        }

    if no_provision:
        return {
            "action": "none",
            "device": None,
            "boot_disk": boot_disk,
            "rejected": rejected,
            "reason": "auto-provisioning is disabled and the boot USB drive has no RBO_DATA partition",
        }

    candidate = select_provisionable_boot_usb(lsblk_data, boot_disk_hint=boot_disk)
    if candidate is None:
        return {
            "action": "none",
            "device": None,
            "boot_disk": boot_disk,
            "rejected": rejected,
            "reason": "the writable Republic Ballot OS boot USB drive has insufficient unallocated space",
        }

    disk = candidate["disk"]
    disk_node = _disk_by_path(lsblk_data, disk)
    if disk_node is None or not _boot_disk_is_eligible(disk_node):
        raise RuntimeError(f"refusing to provision {disk}: boot disk failed USB/writable/signature checks")
    pinned = disk_hardware_identity(disk_node)

    before_parts = set(candidate["existing_partitions"])
    if dry_run:
        return {"action": "dry-run", "disk": disk, "estimated_free_bytes": candidate["estimated_free_bytes"]}

    # Relocate backup GPT header if the hybrid ISO was written to a larger USB stick.
    _run(["sfdisk", "--relocate", "gpt-bak-std", disk], check=False)
    # Append a single Linux filesystem partition in the trailing unallocated space.
    _run(["sfdisk", "--append", "--no-reread", disk], input_text=",+,L\n", check=True)
    _run(["partprobe", disk], check=False)
    _run(["udevadm", "settle", "--timeout=10"], check=False)

    after_data = _read_lsblk()
    after_parts: list[str] = []
    for node, parent in _iter_devices(after_data.get("blockdevices") or []):
        if parent == disk and str(node.get("type") or "").lower() == "part":
            p = str(node.get("path") or "")
            if p.startswith("/dev/"):
                after_parts.append(p)

    new_parts = [p for p in after_parts if p not in before_parts]
    if len(new_parts) != 1:
        raise RuntimeError(f"expected exactly 1 new partition on {disk}, found {new_parts}")

    new_part = new_parts[0]
    # Re-read hardware identity after settle and before formatting. A hotplug
    # swap must never cause mkfs.ext4 to run against a different disk.
    verify_pinned_boot_disk(after_data, pinned, new_partition=new_part)
    _run(["mkfs.ext4", "-F", "-L", LABEL, "-m", "1", new_part], check=True)
    _run(["udevadm", "settle", "--timeout=10"], check=False)
    return {"action": "provisioned", "device": new_part, "disk": disk}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe RBO_DATA first-boot auto-provisioner")
    parser.add_argument("--dry-run", action="store_true", help="Inspect only; do not modify disks")
    parser.add_argument(
        "--no-provision",
        action="store_true",
        help="Resolve an existing RBO_DATA partition on the boot USB stick only; never run sfdisk or mkfs.ext4",
    )
    parser.add_argument("--print-device", action="store_true", help="Print resolved device path only")
    args = parser.parse_args(argv)

    try:
        result = provision_rbo_data(dry_run=args.dry_run, no_provision=args.no_provision)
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
