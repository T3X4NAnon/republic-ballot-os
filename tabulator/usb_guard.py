"""Detect unauthorized USB storage insertions and keep a tamper-evident log.

Republic Ballot OS permits one USB stick only: the drive that booted the
live image, including its ``RBO_DATA`` partition. Any other USB storage
device that appears while the system is running stays unmounted. This
module classifies hotplug events, ignores the authorized boot stick and
non-storage peripherals, records blocked insertions in a SHA3-256 hash
chain, and exposes a poll-worker alert until a poll worker acknowledges it.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from crypto.audit_log import AuditLog, utc_now, verify_chain
from crypto.durable import _fsync_directory
from tabulator.data_dir import resolve_data_dir
from tabulator.os_verify import is_live_booted_iso
from tabulator import rbo_provision

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME_DIR = Path("/run/republic-ballot-os/usb-guard")
DEFAULT_FALLBACK_DIR = ROOT / "var" / "usb-guard"
USB_STORAGE_CLASS = "08"
NON_STORAGE_USB_CLASSES = {
    "01",  # audio
    "02",  # communications
    "03",  # HID: keyboard, mouse, touchscreen
    "05",  # physical
    "06",  # imaging / scanner
    "07",  # printer
    "09",  # hub
    "0a",  # CDC data
    "0b",  # smart card
    "0e",  # video
    "e0",  # wireless controller
    "ef",  # miscellaneous
    "fe",  # application specific
    "ff",  # vendor specific
}
EVENT_BLOCKED = "unauthorized_usb_blocked"
EVENT_DISMISSED = "unauthorized_usb_alert_dismissed"
ALERT_TITLE = "Unauthorized USB drive blocked"
ALERT_MESSAGE = (
    "An unauthorized USB drive was plugged into this machine. "
    "Republic Ballot OS blocked the drive. It was not opened, and no files were read from it."
)
ALERT_INSTRUCTION = (
    "Remove the USB drive now. Tell the presiding judge. Do not use that drive. "
    "Leave the Republic Ballot OS boot drive, the ballot scanner, the printer, "
    "the keyboard, and the mouse in place."
)
ALERT_ACK_LABEL = "I removed the USB drive and told the presiding judge"
_KERNEL_NAME = re.compile(r"^[A-Za-z0-9._+-]+$")
_USB_CLASS = re.compile(r":([0-9A-Fa-f]{2})")
_PART_P_STYLE = re.compile(r"^((?:nvme\d+n\d+|mmcblk\d+|loop\d+|nbd\d+|md\d+))p\d+$")
_PART_LETTER_STYLE = re.compile(r"^((?:sd|vd|xvd|hd)[a-z]+)\d+$")

_BOOT_DISK_CACHE_TTL = 30.0
_boot_disk_cache_key: tuple[str, bool] | None = None
_boot_disk_cache_at: float = 0.0
_boot_disk_cache_val: set[str] = set()


def _test_env_allowed() -> bool:
    return (
        os.environ.get("RBO_ALLOW_TEST_ENV", "").strip() == "1"
        or "PYTEST_CURRENT_TEST" in os.environ
    )


def _ensure_dir_0700(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_fsync_0600(path: Path, text: str, *, encoding: str = "utf-8") -> Path:
    """Atomically write ``text`` to ``path`` with 0o600 permissions and fsync."""
    target = Path(path)
    _ensure_dir_0700(target.parent)
    tmp_name = f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    tmp = target.with_name(tmp_name)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
        _fsync_directory(target.parent)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def guard_enabled() -> bool:
    """Return True when live USB watching should run."""
    flag = os.environ.get("RBO_USB_GUARD", "").strip().lower()
    if flag in {"1", "true", "yes"}:
        return True
    if flag in {"0", "false", "no"}:
        return False
    return is_live_booted_iso()


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _normalize_hex(value: Any) -> str:
    text = _as_str(value).lower().replace("0x", "")
    return text


def usb_interface_classes(raw: Any) -> set[str]:
    """Parse udev ``ID_USB_INTERFACES`` values such as ``:080650:``."""
    text = _as_str(raw)
    if not text:
        return set()
    return {match.group(1).lower() for match in _USB_CLASS.finditer(text)}


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _sysfs_root() -> Path:
    override = os.environ.get("RBO_USB_SYSFS", "").strip()
    return Path(override) if override else Path("/sys")


def _canonical_path(value: str) -> str:
    text = _as_str(value)
    if not text:
        return ""
    try:
        if os.path.exists(text) or os.path.islink(text):
            return os.path.realpath(text)
    except OSError:
        pass
    return text


def parent_disk_name(kernel_name: str, sysfs_root: Path | None = None) -> str:
    """Return the whole-disk kernel name for a disk or partition."""
    name = Path(kernel_name).name
    if not name:
        return ""
    root = sysfs_root or _sysfs_root()
    block = root / "block" / name
    if block.exists():
        return name
    partition = root / "class" / "block" / name
    if partition.exists():
        parent = partition / ".."
        try:
            resolved = parent.resolve()
            if (resolved / "queue").exists() or (root / "block" / resolved.name).exists():
                return resolved.name
        except OSError:
            pass
    match = _PART_P_STYLE.match(name)
    if match:
        return match.group(1)
    match = _PART_LETTER_STYLE.match(name)
    if match:
        return match.group(1)
    return name


def _usb_device_dir(block_dir: Path) -> Path | None:
    device = block_dir / "device"
    try:
        current = device.resolve() if device.exists() else block_dir.resolve()
    except OSError:
        current = device if device.exists() else block_dir
    for _ in range(12):
        if (current / "idVendor").exists() and (current / "idProduct").exists():
            return current
        if current.parent == current:
            break
        current = current.parent
    return None


def device_from_sysfs(kernel_name: str, sysfs_root: Path | None = None) -> dict[str, Any]:
    """Collect USB identity fields for a kernel block device name."""
    root = sysfs_root or _sysfs_root()
    name = Path(kernel_name).name
    disk_name = parent_disk_name(name, root)
    block_dir = root / "block" / disk_name
    class_dir = root / "class" / "block" / name
    usb_dir = _usb_device_dir(block_dir if block_dir.exists() else class_dir)
    removable = _read_text(block_dir / "removable")
    vendor = _read_text(usb_dir / "idVendor") if usb_dir else ""
    product = _read_text(usb_dir / "idProduct") if usb_dir else ""
    serial = _read_text(usb_dir / "serial") if usb_dir else ""
    manufacturer = _read_text(usb_dir / "manufacturer") if usb_dir else ""
    product_name = _read_text(usb_dir / "product") if usb_dir else ""
    busnum = _read_text(usb_dir / "busnum") if usb_dir else ""
    devnum = _read_text(usb_dir / "devnum") if usb_dir else ""
    devpath = ""
    try:
        target = class_dir if class_dir.exists() else block_dir
        if target.exists():
            devpath = os.path.realpath(str(target))
    except OSError:
        devpath = ""
    interfaces = ""
    if usb_dir:
        classes: list[str] = []
        for child in sorted(usb_dir.glob("*:*")):
            iface = _read_text(child / "bInterfaceClass")
            if iface:
                classes.append(iface.lower().zfill(2))
        if classes:
            interfaces = ":" + ":".join(f"{item}0000"[:6] for item in classes) + ":"
        device_class = _read_text(usb_dir / "bDeviceClass")
        if device_class and device_class not in {"00", "0"}:
            interfaces = f":{device_class.zfill(2)}0000:" + interfaces
    norm_devpath = devpath.replace("\\", "/")
    bus = "usb" if (usb_dir or "/usb" in norm_devpath or "-usb-" in norm_devpath) else ""
    if not bus and removable == "1":
        bus = "usb"
    return {
        "action": "add",
        "subsystem": "block",
        "devtype": "partition" if name != disk_name else "disk",
        "kernel_name": name,
        "disk_name": disk_name,
        "devname": f"/dev/{name}",
        "disk_devname": f"/dev/{disk_name}",
        "id_bus": bus,
        "id_vendor_id": vendor,
        "id_model_id": product,
        "id_serial_short": serial,
        "id_vendor": manufacturer,
        "id_model": product_name,
        "id_usb_interfaces": interfaces,
        "devpath": devpath,
        "id_path": devpath,
        "busnum": busnum,
        "devnum": devnum,
        "removable": removable,
    }


def _findmnt_source(mountpoint: str) -> str:
    try:
        proc = subprocess.run(
            ["findmnt", "-n", "-o", "SOURCE", "--target", mountpoint],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return ""
    source = proc.stdout.strip()
    return source if proc.returncode == 0 and source.startswith("/dev/") else ""


def _add_canonical_disk(disks: set[str], path: str) -> None:
    text = _as_str(path)
    if not text:
        return
    resolved = _canonical_path(text)
    if resolved.startswith("/dev/"):
        disk = parent_disk_name(Path(resolved).name)
        if disk:
            disks.add(f"/dev/{disk}")
        disks.add(resolved)
    elif text.startswith("/dev/"):
        disks.add(text)


def authorized_boot_disks(*, use_cache: bool = True) -> set[str]:
    """Return canonical disk paths that belong to the Republic Ballot OS boot USB stick."""
    global _boot_disk_cache_key, _boot_disk_cache_at, _boot_disk_cache_val
    test_allowed = _test_env_allowed()
    override = os.environ.get("RBO_USB_BOOT_DISK", "").strip() if test_allowed else ""
    cache_key = (override, test_allowed)
    now = time.monotonic()
    if (
        use_cache
        and _boot_disk_cache_key == cache_key
        and (now - _boot_disk_cache_at) < _BOOT_DISK_CACHE_TTL
    ):
        return set(_boot_disk_cache_val)

    disks: set[str] = set()
    if override and test_allowed and override.startswith("/dev/"):
        _add_canonical_disk(disks, override)
    try:
        lsblk_data = rbo_provision._read_lsblk()
        medium = rbo_provision._detect_live_medium_source()
        detected = rbo_provision.detect_boot_disk(lsblk_data, medium_source=medium)
        if detected:
            _add_canonical_disk(disks, detected)
    except Exception:
        lsblk_data = {}
    for mountpoint in ("/run/live/medium", "/lib/live/mount/medium", "/mnt/rbo-data"):
        source = _findmnt_source(mountpoint)
        if not source:
            continue
        canonical_src = _canonical_path(source)
        parent = rbo_provision.partition_parent_disk(lsblk_data, canonical_src) if lsblk_data else None
        if parent:
            _add_canonical_disk(disks, parent)
        else:
            _add_canonical_disk(disks, "/dev/" + parent_disk_name(Path(canonical_src).name))

    _boot_disk_cache_key = cache_key
    _boot_disk_cache_at = now
    _boot_disk_cache_val = set(disks)
    return disks


def classify_usb_event(
    event: dict[str, Any],
    *,
    boot_disks: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Classify a USB hotplug event.

    Returns a dict with ``decision`` of ``ignore`` or ``block``.
    """
    action = _as_str(event.get("action") or "add").lower()
    subsystem = _as_str(event.get("subsystem")).lower()
    devtype = _as_str(event.get("devtype")).lower()
    bus = _as_str(event.get("id_bus") or event.get("bus")).lower()
    removable = _as_str(event.get("removable"))
    interfaces = usb_interface_classes(event.get("id_usb_interfaces"))
    kernel_name = Path(_as_str(event.get("kernel_name") or event.get("devname") or "")).name
    disk_name = _as_str(event.get("disk_name")) or parent_disk_name(kernel_name)
    disk_devname = _as_str(event.get("disk_devname")) or (f"/dev/{disk_name}" if disk_name else "")
    devpath = _canonical_path(_as_str(event.get("devpath")))
    id_path = _as_str(event.get("id_path")) or devpath
    busnum = _as_str(event.get("busnum"))
    devnum = _as_str(event.get("devnum"))

    authorized_names: set[str] = set()
    for item in boot_disks if boot_disks is not None else authorized_boot_disks():
        text = _as_str(item)
        if not text:
            continue
        canonical = _canonical_path(text)
        for candidate in (text, canonical):
            authorized_names.add(Path(candidate).name)
            authorized_names.add(candidate)

    result = {
        "decision": "ignore",
        "reason": "",
        "kernel_name": kernel_name,
        "disk_name": disk_name,
        "disk_devname": disk_devname,
        "vendor_id": _normalize_hex(event.get("id_vendor_id") or event.get("vendor_id")),
        "product_id": _normalize_hex(event.get("id_model_id") or event.get("product_id")),
        "serial": _as_str(event.get("id_serial_short") or event.get("serial")),
        "vendor": _as_str(event.get("id_vendor") or event.get("vendor")),
        "product": _as_str(event.get("id_model") or event.get("product")),
        "devpath": devpath,
        "id_path": id_path,
        "busnum": busnum,
        "devnum": devnum,
        "devname": _as_str(event.get("devname") or (f"/dev/{kernel_name}" if kernel_name else "")),
        "interfaces": sorted(interfaces),
    }

    if action and action not in {"add", "change", "bind"}:
        result["reason"] = "not an insertion event"
        return result

    if interfaces and USB_STORAGE_CLASS not in interfaces:
        result["reason"] = "non-storage USB peripheral"
        return result

    if subsystem == "usb" and devtype in {"usb_device", "usb_interface"} and USB_STORAGE_CLASS not in interfaces:
        result["reason"] = "USB device is not mass storage"
        return result

    lower_paths = f"{devpath} {id_path}".lower().replace("\\", "/")
    is_usb_path = "-usb-" in lower_paths or "/usb" in lower_paths
    is_removable_external = removable == "1"
    is_usb_storage = (
        bus == "usb"
        or USB_STORAGE_CLASS in interfaces
        or is_usb_path
        or (subsystem == "block" and is_removable_external)
    )

    if bus and bus != "usb" and not is_usb_storage:
        result["reason"] = "not a USB device"
        return result

    if subsystem == "usb" and USB_STORAGE_CLASS in interfaces and not disk_name:
        result["reason"] = "waiting for USB storage disk"
        return result

    if subsystem == "block" and not is_usb_storage:
        result["reason"] = "not a removable or USB block device"
        return result

    if disk_name and (disk_name in authorized_names or disk_devname in authorized_names):
        result["reason"] = "authorized Republic Ballot OS boot USB"
        return result

    if is_usb_storage and (subsystem == "block" or bool(disk_name)):
        result["decision"] = "block"
        result["reason"] = "unauthorized USB storage"
        return result

    result["reason"] = "not unauthorized USB storage"
    return result


def device_fingerprint(classified: dict[str, Any]) -> str:
    parts = [
        classified.get("vendor_id") or "",
        classified.get("product_id") or "",
        classified.get("serial") or "",
        classified.get("disk_devname") or classified.get("devname") or "",
        classified.get("devpath") or classified.get("id_path") or "",
        classified.get("busnum") or "",
        classified.get("devnum") or "",
    ]
    return "|".join(parts)


class UsbGuard:
    """Watch USB storage insertions, persist a hash chain, and hold alerts."""

    def __init__(
        self,
        runtime_dir: str | Path | None = None,
        persist_dir: str | Path | None = None,
        sysfs_root: str | Path | None = None,
        boot_disks: Iterable[str] | None = None,
        enabled: bool | None = None,
    ) -> None:
        self.enabled = guard_enabled() if enabled is None else bool(enabled)
        self.runtime_dir = Path(runtime_dir) if runtime_dir is not None else Path(
            os.environ.get("RBO_USB_GUARD_DIR", "").strip() or DEFAULT_RUNTIME_DIR
        )
        self._explicit_persist_dir = Path(persist_dir) if persist_dir is not None else None
        self.sysfs_root = Path(sysfs_root) if sysfs_root is not None else _sysfs_root()
        self._boot_disks_override = list(boot_disks) if boot_disks is not None else None
        self.audit = AuditLog()
        self._attached: set[str] = set()
        self._pending_session_records: list[dict[str, Any]] = []
        self._session_ingested: set[str] = set()
        self._dismissed_ids: set[str] = set()
        self.integrity_error: str | None = None
        self.quarantined_path: str | None = None
        self.storage_error: str | None = None
        self.storage_mode: str = "persistent"
        self._load()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _ensure_dir_0700(self.runtime_dir)
        lock_path = self.runtime_dir / "lock"
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def persist_dir(self) -> Path:
        if self._explicit_persist_dir is not None:
            self.storage_mode = "persistent"
            return self._explicit_persist_dir
        env = os.environ.get("RBO_USB_AUDIT_DIR", "").strip()
        if env:
            self.storage_mode = "persistent"
            return Path(env)
        data_dir = resolve_data_dir()
        if data_dir is not None:
            self.storage_mode = "persistent"
            return data_dir
        self.storage_mode = "ram_only"
        if not self.storage_error:
            self.storage_error = (
                "RBO_DATA partition is unavailable; USB audit log is running in RAM-only fallback mode."
            )
        return DEFAULT_FALLBACK_DIR

    def persist_path(self) -> Path:
        return self.persist_dir() / "usb_audit.json"

    def ingested_path(self) -> Path:
        return self.persist_dir() / "usb_ingested.json"

    def spool_dir(self) -> Path:
        return self.runtime_dir / "spool"

    def quarantine_dir(self) -> Path:
        return self.spool_dir() / "quarantine"

    def boot_disks(self) -> list[str]:
        if self._boot_disks_override is not None:
            return list(self._boot_disks_override)
        return sorted(authorized_boot_disks())

    def _quarantine_audit_file(self, path: Path, reason: str) -> None:
        ts = utc_now().replace(":", "").replace("-", "")
        dest = path.with_name(f"{path.name}.corrupt.{ts}.{uuid.uuid4().hex[:8]}")
        try:
            os.replace(path, dest)
            try:
                os.chmod(dest, 0o600)
            except OSError:
                pass
            try:
                _fsync_directory(dest.parent)
            except OSError:
                pass
            self.quarantined_path = str(dest)
            self.integrity_error = (
                f"USB audit log integrity failure ({reason}); quarantined corrupt file to {dest.name}. "
                "Tell the presiding judge before continuing."
            )
        except OSError as exc:
            self.integrity_error = (
                f"USB audit log integrity failure ({reason}); quarantine failed ({exc}). "
                "Tell the presiding judge before continuing."
            )

    def _load_ingested_hashes(self) -> None:
        ing_path = self.ingested_path()
        if not ing_path.is_file():
            return
        try:
            data = json.loads(ing_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        hashes = data.get("ingested_hashes") if isinstance(data, dict) else None
        if isinstance(hashes, list):
            for item in hashes:
                text = _as_str(item)
                if text:
                    self._session_ingested.add(text)

    def _save_ingested_hashes(self) -> None:
        if self.integrity_error:
            return
        try:
            _write_fsync_0600(
                self.ingested_path(),
                json.dumps(
                    {"ingested_hashes": sorted(self._session_ingested), "updated_at": utc_now()},
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            )
        except OSError as exc:
            self.storage_error = f"Unable to persist ingested USB audit state: {exc}"

    def _load(self) -> None:
        self._load_ingested_hashes()
        path = self.persist_path()
        if not path.is_file():
            return
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            self.storage_error = f"Unable to read USB audit log: {exc}"
            return
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._quarantine_audit_file(path, f"invalid JSON: {exc.msg}")
            return
        records = payload.get("records") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            self._quarantine_audit_file(path, "audit records field is not a list")
            return
        ok, detail = verify_chain("audit", records)
        if not ok:
            self._quarantine_audit_file(path, f"hash chain verification failed: {detail}")
            return
        self.audit._records = [dict(record) for record in records]
        self._dismissed_ids = set()
        pending: list[dict[str, Any]] = []
        for record in records:
            event_hash = _as_str(record.get("hash"))
            if record.get("event") == EVENT_DISMISSED:
                event_id = _as_str((record.get("payload") or {}).get("event_id"))
                if event_id:
                    self._dismissed_ids.add(event_id)
            if event_hash and event_hash not in self._session_ingested:
                pending.append(dict(record))
        self._pending_session_records = pending

    def _save(self, *, force: bool = False) -> None:
        if self.integrity_error and not force:
            # Never silently overwrite or mask a tampered/corrupted audit log.
            return
        path = self.persist_path()
        payload = {
            "format": "republic-ballot-os-usb-audit",
            "hash": "SHA3-256",
            "records": self.audit.records,
        }
        try:
            _write_fsync_0600(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        except OSError as exc:
            self.storage_mode = "ram_only"
            self.storage_error = f"USB audit log write failed (RAM-only fallback): {exc}"

    def observe(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Classify one event and record a blocked unauthorized storage insertion."""
        classified = classify_usb_event(event, boot_disks=self.boot_disks())
        if classified["decision"] != "block":
            return None
        fingerprint = device_fingerprint(classified)
        with self._locked():
            self._load()
            if fingerprint in self._attached:
                return None
            return self._record_block(classified, fingerprint)

    def _record_block(self, classified: dict[str, Any], fingerprint: str) -> dict[str, Any]:
        recorded_at = utc_now()
        payload = {
            "blocked": True,
            "mounted": False,
            "vendor_id": classified["vendor_id"],
            "product_id": classified["product_id"],
            "serial": classified["serial"],
            "vendor": classified["vendor"],
            "product": classified["product"],
            "devname": classified["devname"],
            "disk_devname": classified["disk_devname"],
            "devpath": classified["devpath"],
            "id_path": classified["id_path"],
            "busnum": classified["busnum"],
            "devnum": classified["devnum"],
            "device_fingerprint": fingerprint,
            "recorded_at": recorded_at,
        }
        record = self.audit.record(EVENT_BLOCKED, payload)
        self._attached.add(fingerprint)
        self._pending_session_records.append(dict(record))
        self._save()
        self._write_alert_snapshot()
        return dict(record)

    def observe_kernel_name(self, kernel_name: str) -> dict[str, Any] | None:
        if not _KERNEL_NAME.match(kernel_name):
            raise ValueError("invalid kernel device name")
        event = device_from_sysfs(kernel_name, self.sysfs_root)
        return self.observe(event)

    def enqueue_kernel_name(self, kernel_name: str) -> Path:
        """Atomically write a unique spool file for the kiosk to ingest."""
        if not _KERNEL_NAME.match(kernel_name):
            raise ValueError("invalid kernel device name")
        spool = self.spool_dir()
        _ensure_dir_0700(spool)
        filename = f"{time.monotonic_ns():020d}-{uuid.uuid4().hex}-{kernel_name}.json"
        path = spool / filename
        _write_fsync_0600(
            path,
            json.dumps({"kernel_name": kernel_name, "queued_at": utc_now()}) + "\n",
        )
        return path

    def _quarantine_spool_file(self, path: Path) -> None:
        qdir = self.quarantine_dir()
        _ensure_dir_0700(qdir)
        dest = qdir / path.name
        if dest.exists():
            dest = qdir / f"{path.stem}.{uuid.uuid4().hex[:8]}{path.suffix}"
        try:
            os.replace(path, dest)
            try:
                os.chmod(dest, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    def poll(self) -> list[dict[str, Any]]:
        """Ingest spool files and scan sysfs for newly attached USB storage."""
        if not self.enabled:
            return []
        new_records: list[dict[str, Any]] = []
        spool = self.spool_dir()
        if spool.is_dir():
            for path in sorted(spool.glob("*.json")):
                if not path.is_file():
                    continue
                valid = False
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(payload, dict):
                        kernel_name = _as_str(payload.get("kernel_name"))
                        if kernel_name and _KERNEL_NAME.match(kernel_name):
                            valid = True
                            record = self.observe_kernel_name(kernel_name)
                            if record:
                                new_records.append(record)
                except (OSError, json.JSONDecodeError, ValueError):
                    valid = False
                if valid:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                else:
                    self._quarantine_spool_file(path)
        new_records.extend(self.scan_sysfs())
        self._refresh_attached_from_sysfs()
        return new_records

    def scan_sysfs(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        block_dir = self.sysfs_root / "block"
        if not block_dir.is_dir():
            return records
        for entry in sorted(block_dir.iterdir()):
            name = entry.name
            if name.startswith(("loop", "ram", "sr", "dm-")):
                continue
            record = self.observe_kernel_name(name)
            if record:
                records.append(record)
        return records

    def _refresh_attached_from_sysfs(self) -> None:
        block_dir = self.sysfs_root / "block"
        if not block_dir.is_dir():
            return
        present: set[str] = set()
        for entry in block_dir.iterdir():
            try:
                event = device_from_sysfs(entry.name, self.sysfs_root)
                classified = classify_usb_event(event, boot_disks=self.boot_disks())
                if classified["decision"] == "block":
                    present.add(device_fingerprint(classified))
            except OSError:
                continue
        # Keep fingerprints that are still present so a still-inserted stick
        # does not generate a second alert. Drop missing sticks so a replug
        # or rapid swap on the same port is treated as a new insertion.
        self._attached = present

    def pending_session_records(self) -> list[dict[str, Any]]:
        return [
            dict(record)
            for record in self._pending_session_records
            if _as_str(record.get("hash")) not in self._session_ingested
        ]

    def mark_session_ingested(self, records: Iterable[dict[str, Any]]) -> None:
        changed = False
        for record in records:
            event_hash = _as_str(record.get("hash"))
            if event_hash and event_hash not in self._session_ingested:
                self._session_ingested.add(event_hash)
                changed = True
        self._pending_session_records = [
            record
            for record in self._pending_session_records
            if _as_str(record.get("hash")) not in self._session_ingested
        ]
        if changed:
            self._save_ingested_hashes()

    def active_alerts(self) -> list[dict[str, Any]]:
        alerts = []
        for record in self.audit.records:
            if record.get("event") != EVENT_BLOCKED:
                continue
            event_id = record.get("hash") or ""
            if event_id in self._dismissed_ids:
                continue
            payload = record.get("payload") or {}
            alerts.append(
                {
                    "event_id": event_id,
                    "recorded_at": record.get("recorded_at") or payload.get("recorded_at"),
                    "title": ALERT_TITLE,
                    "message": ALERT_MESSAGE,
                    "instruction": ALERT_INSTRUCTION,
                    "ack_label": ALERT_ACK_LABEL,
                    "vendor_id": payload.get("vendor_id") or "",
                    "product_id": payload.get("product_id") or "",
                    "serial": payload.get("serial") or "",
                    "devname": payload.get("devname") or "",
                    "blocked": True,
                }
            )
        return alerts

    def active_alert(self) -> dict[str, Any] | None:
        alerts = self.active_alerts()
        return alerts[0] if alerts else None

    def dismiss(self, event_id: str) -> dict[str, Any]:
        event_id = _as_str(event_id)
        if not event_id:
            raise ValueError("event_id is required")
        with self._locked():
            self._load()
            match = None
            for record in self.audit.records:
                if record.get("event") == EVENT_BLOCKED and record.get("hash") == event_id:
                    match = record
                    break
            if match is None:
                raise KeyError("unknown USB alert")
            if event_id in self._dismissed_ids:
                return dict(match)
            recorded_at = utc_now()
            payload = {
                "event_id": event_id,
                "dismissed_at": recorded_at,
                "vendor_id": (match.get("payload") or {}).get("vendor_id") or "",
                "product_id": (match.get("payload") or {}).get("product_id") or "",
                "serial": (match.get("payload") or {}).get("serial") or "",
            }
            record = self.audit.record(EVENT_DISMISSED, payload)
            self._dismissed_ids.add(event_id)
            self._pending_session_records.append(dict(record))
            self._save()
            self._write_alert_snapshot()
            return dict(record)

    def _write_alert_snapshot(self) -> None:
        _ensure_dir_0700(self.runtime_dir)
        snapshot = {
            "alert": self.active_alert(),
            "integrity_error": self.integrity_error,
            "storage_error": self.storage_error,
            "storage_mode": self.storage_mode,
            "updated_at": utc_now(),
        }
        try:
            _write_fsync_0600(
                self.runtime_dir / "alert.json",
                json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
            )
        except OSError:
            pass

    def status(self) -> dict[str, Any]:
        alert = self.active_alert()
        return {
            "enabled": self.enabled,
            "alert": alert,
            "pending_count": len(self.active_alerts()),
            "audit_head": self.audit.head,
            "integrity_error": self.integrity_error,
            "quarantined_path": self.quarantined_path,
            "storage_error": self.storage_error,
            "storage_mode": self.storage_mode,
            "degraded": bool(self.integrity_error or self.storage_error or self.storage_mode == "ram_only"),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Republic Ballot OS unauthorized USB storage guard")
    parser.add_argument("--kernel-name", help="Block device kernel name reported by udev")
    parser.add_argument("--enqueue", action="store_true", help="Write a spool event for the kiosk")
    parser.add_argument("--scan", action="store_true", help="Scan attached sysfs block devices")
    args = parser.parse_args(argv)

    guard = UsbGuard(enabled=True)
    if args.kernel_name:
        if args.enqueue:
            guard.enqueue_kernel_name(args.kernel_name)
        else:
            guard.observe_kernel_name(args.kernel_name)
    if args.scan:
        guard.poll()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
