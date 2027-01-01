"""Unauthorized USB storage detection, audit logging, and kiosk alerts."""

from __future__ import annotations

import json
from pathlib import Path

from crypto.audit_log import verify_chain
from crypto.verify_bundle import verify_bundle
from tabulator.session import PrecinctSession
from tabulator.usb_guard import (
    ALERT_ACK_LABEL,
    ALERT_INSTRUCTION,
    ALERT_MESSAGE,
    ALERT_TITLE,
    EVENT_BLOCKED,
    EVENT_DISMISSED,
    UsbGuard,
    classify_usb_event,
)
from ui.app import session as kiosk_session
import ui.app as kiosk_app

ROOT = Path(__file__).resolve().parents[1]


def _guard(tmp_path: Path, **kwargs) -> UsbGuard:
    return UsbGuard(
        runtime_dir=tmp_path / "run",
        persist_dir=tmp_path / "persist",
        sysfs_root=tmp_path / "sys",
        boot_disks=kwargs.pop("boot_disks", ["/dev/sdb"]),
        enabled=kwargs.pop("enabled", True),
        **kwargs,
    )


def _storage_event(**overrides):
    event = {
        "action": "add",
        "subsystem": "block",
        "devtype": "disk",
        "kernel_name": "sdc",
        "disk_name": "sdc",
        "devname": "/dev/sdc",
        "disk_devname": "/dev/sdc",
        "id_bus": "usb",
        "id_vendor_id": "0781",
        "id_model_id": "5583",
        "id_serial_short": "SPAREDRIVE01",
        "id_usb_interfaces": ":080650:",
        "devpath": "/devices/pci0000:00/usb1/1-2/1-2:1.0",
        "id_path": "pci-0000:00:14.0-usb-0:2:1.0-scsi-0:0:0:0",
        "removable": "1",
    }
    event.update(overrides)
    return event


def _write_sysfs_disk(sysfs: Path, name: str, *, vendor: str, product: str, serial: str, usb: bool = True) -> None:
    block = sysfs / "block" / name
    device = block / "device"
    device.mkdir(parents=True)
    (block / "removable").write_text("1\n" if usb else "0\n", encoding="utf-8")
    if usb:
        (device / "idVendor").write_text(vendor + "\n", encoding="utf-8")
        (device / "idProduct").write_text(product + "\n", encoding="utf-8")
        (device / "serial").write_text(serial + "\n", encoding="utf-8")
        (device / "manufacturer").write_text("TestVendor\n", encoding="utf-8")
        (device / "product").write_text("TestDisk\n", encoding="utf-8")
        iface = device / "1-2:1.0"
        iface.mkdir()
        (iface / "bInterfaceClass").write_text("08\n", encoding="utf-8")
    class_block = sysfs / "class" / "block" / name
    class_block.mkdir(parents=True)


def test_classify_blocks_unauthorized_usb_storage_and_ignores_boot_and_peripherals():
    blocked = classify_usb_event(_storage_event(), boot_disks=["/dev/sdb"])
    assert blocked["decision"] == "block"
    assert blocked["vendor_id"] == "0781"
    assert blocked["product_id"] == "5583"
    assert blocked["serial"] == "SPAREDRIVE01"

    boot = classify_usb_event(
        _storage_event(kernel_name="sdb", disk_name="sdb", devname="/dev/sdb", disk_devname="/dev/sdb"),
        boot_disks=["/dev/sdb"],
    )
    assert boot["decision"] == "ignore"
    assert "boot USB" in boot["reason"]

    boot_part = classify_usb_event(
        _storage_event(
            kernel_name="sdb3",
            disk_name="sdb",
            devname="/dev/sdb3",
            disk_devname="/dev/sdb",
            devtype="partition",
        ),
        boot_disks=["/dev/sdb"],
    )
    assert boot_part["decision"] == "ignore"

    for interfaces, label in (
        (":030000:", "keyboard"),
        (":030102:", "mouse"),
        (":070100:", "printer"),
        (":060101:", "scanner"),
        (":090000:", "hub"),
    ):
        peripheral = classify_usb_event(
            {
                "action": "add",
                "subsystem": "usb",
                "devtype": "usb_device",
                "id_bus": "usb",
                "id_usb_interfaces": interfaces,
                "id_vendor_id": "03f0",
                "id_model_id": "1234",
            },
            boot_disks=["/dev/sdb"],
        )
        assert peripheral["decision"] == "ignore", label

    internal = classify_usb_event(
        {
            "action": "add",
            "subsystem": "block",
            "devtype": "disk",
            "kernel_name": "nvme0n1",
            "disk_name": "nvme0n1",
            "id_bus": "nvme",
        },
        boot_disks=["/dev/sdb"],
    )
    assert internal["decision"] == "ignore"


def test_unauthorized_usb_event_is_hash_chained_with_device_fields(tmp_path):
    guard = _guard(tmp_path)
    record = guard.observe(_storage_event())
    assert record is not None
    assert record["event"] == EVENT_BLOCKED
    payload = record["payload"]
    assert payload["blocked"] is True
    assert payload["mounted"] is False
    assert payload["vendor_id"] == "0781"
    assert payload["product_id"] == "5583"
    assert payload["serial"] == "SPAREDRIVE01"
    assert payload["devname"] == "/dev/sdc"
    assert payload["id_path"]
    assert payload["recorded_at"]
    ok, detail = guard.audit.verify()
    assert ok, detail
    saved = json.loads((tmp_path / "persist" / "usb_audit.json").read_text(encoding="utf-8"))
    chain_ok, chain_detail = verify_chain("audit", saved["records"])
    assert chain_ok, chain_detail

    duplicate = guard.observe(_storage_event())
    assert duplicate is None

    saved["records"][0]["payload"]["serial"] = "TAMPERED"
    tampered_ok, _ = verify_chain("audit", saved["records"])
    assert tampered_ok is False


def test_boot_usb_and_non_storage_events_are_not_logged(tmp_path):
    guard = _guard(tmp_path)
    assert guard.observe(
        _storage_event(kernel_name="sdb", disk_name="sdb", devname="/dev/sdb", disk_devname="/dev/sdb")
    ) is None
    assert guard.observe(
        {
            "action": "add",
            "subsystem": "usb",
            "devtype": "usb_device",
            "id_bus": "usb",
            "id_usb_interfaces": ":030000:",
        }
    ) is None
    assert guard.audit.records == []
    assert guard.active_alert() is None


def test_sysfs_scan_records_unauthorized_disk_and_skips_boot_disk(tmp_path):
    sysfs = tmp_path / "sys"
    _write_sysfs_disk(sysfs, "sdb", vendor="0781", product="5581", serial="BOOTSTICK")
    _write_sysfs_disk(sysfs, "sdc", vendor="0781", product="5583", serial="SPAREDRIVE01")
    guard = _guard(tmp_path)
    records = guard.scan_sysfs()
    assert len(records) == 1
    assert records[0]["payload"]["serial"] == "SPAREDRIVE01"
    assert records[0]["payload"]["disk_devname"] == "/dev/sdc"

    guard.dismiss(records[0]["hash"])
    assert guard.active_alert() is None
    guard.poll()
    assert guard.active_alert() is None

    for path in (sysfs / "block" / "sdc").rglob("*"):
        if path.is_file():
            path.unlink()
    for path in sorted((sysfs / "block" / "sdc").rglob("*"), reverse=True):
        if path.is_dir():
            path.rmdir()
    (sysfs / "block" / "sdc").rmdir()
    (sysfs / "class" / "block" / "sdc").rmdir()
    guard.poll()
    _write_sysfs_disk(sysfs, "sdc", vendor="0781", product="5583", serial="SPAREDRIVE01")
    replug = guard.poll()
    assert len(replug) == 1
    assert guard.active_alert() is not None


def test_alert_requires_acknowledgment_and_logs_dismissal(tmp_path):
    guard = _guard(tmp_path)
    record = guard.observe(_storage_event())
    alert = guard.active_alert()
    assert alert is not None
    assert alert["title"] == ALERT_TITLE
    assert alert["message"] == ALERT_MESSAGE
    assert "presiding judge" in alert["instruction"]
    assert alert["ack_label"] == ALERT_ACK_LABEL
    assert alert["event_id"] == record["hash"]

    dismissed = guard.dismiss(record["hash"])
    assert dismissed["event"] == EVENT_DISMISSED
    assert dismissed["payload"]["event_id"] == record["hash"]
    assert dismissed["payload"]["dismissed_at"]
    assert guard.active_alert() is None
    events = [item["event"] for item in guard.audit.records]
    assert events == [EVENT_BLOCKED, EVENT_DISMISSED]
    ok, detail = guard.audit.verify()
    assert ok, detail


def test_kiosk_status_surfaces_alert_and_ack_logs_without_losing_ballots(
    tmp_path, mock_sane_scanner, monkeypatch
):
    kiosk_session.reset()
    guard = _guard(tmp_path)
    monkeypatch.setattr(kiosk_app, "usb_guard", guard)

    from fastapi.testclient import TestClient
    from ui.app import KIOSK_TOKEN, app

    client = TestClient(app, base_url="http://127.0.0.1:8080")
    client.headers.update({"Authorization": f"Bearer {KIOSK_TOKEN}"})

    home = client.get("/")
    assert home.status_code == 200
    assert 'id="usb-alert"' in home.text
    assert ALERT_TITLE in home.text
    assert "Tell the presiding judge" in home.text
    assert ALERT_ACK_LABEL in home.text
    assert "human" not in home.text.lower()
    js = client.get("/static/app.js").text
    assert "/api/usb-alert/ack" in js
    assert "usb-alert" in js

    confirm = client.post(
        "/api/clock/confirm",
        json={"worker_1": "Morgan Ellis", "worker_2": "Riley Chen"},
    )
    assert confirm.status_code == 200
    opened = client.post("/api/open")
    assert opened.status_code == 200
    scan = client.post("/api/scan")
    assert scan.status_code == 200
    assert scan.json()["ballot_id"] == "B-0001"

    recorded = guard.observe(_storage_event())
    status = client.get("/api/status")
    assert status.status_code == 200
    alert = status.json()["usb_alert"]
    assert alert["title"] == ALERT_TITLE
    assert alert["event_id"] == recorded["hash"]
    assert status.json()["session"]["ballots_cast"] == 1

    ack = client.post("/api/usb-alert/ack", json={"event_id": recorded["hash"]})
    assert ack.status_code == 200
    assert ack.json()["usb_alert"] is None
    assert ack.json()["session"]["ballots_cast"] == 1
    assert kiosk_session.ballots[0]["ballot_id"] == "B-0001"

    events = [item["event"] for item in kiosk_session.audit.records]
    assert EVENT_BLOCKED in events
    assert EVENT_DISMISSED in events
    dismissal = next(item for item in kiosk_session.audit.records if item["event"] == EVENT_DISMISSED)
    assert dismissal["payload"]["event_id"] == recorded["hash"]

    closed = client.post("/api/close", json={"worker_1": "Sam Patel", "worker_2": "Casey Nguyen"})
    assert closed.status_code == 200
    bundle = kiosk_session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"], report
    close_events = [item["event"] for item in bundle["payload"]["audit_log"]]
    assert EVENT_BLOCKED in close_events
    assert EVENT_DISMISSED in close_events
    assert bundle["payload"]["tally"]["ballots_cast"] == 1


def test_usb_event_before_open_is_ingested_when_precinct_opens(tmp_path, monkeypatch):
    kiosk_session.reset()
    guard = _guard(tmp_path)
    monkeypatch.setattr(kiosk_app, "usb_guard", guard)
    recorded = guard.observe(_storage_event())

    from fastapi.testclient import TestClient
    from ui.app import KIOSK_TOKEN, app

    client = TestClient(app, base_url="http://127.0.0.1:8080")
    client.headers.update({"Authorization": f"Bearer {KIOSK_TOKEN}"})
    status = client.get("/api/status").json()
    assert status["usb_alert"]["event_id"] == recorded["hash"]
    confirm = client.post(
        "/api/clock/confirm",
        json={"worker_1": "Morgan Ellis", "worker_2": "Riley Chen"},
    )
    assert confirm.status_code == 200
    opened = client.post("/api/open")
    assert opened.status_code == 200
    events = [item["event"] for item in kiosk_session.audit.records]
    assert EVENT_BLOCKED in events


def test_session_scan_continues_after_usb_event(tmp_path, mock_sane_scanner):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    guard = _guard(tmp_path)
    record = guard.observe(_storage_event())
    session.record_usb_event(record)
    session.scan_ballot()
    assert len(session.ballots) == 2
    session.record_usb_event(guard.dismiss(record["hash"]))
    snapshot = session.close_precinct("Sam Patel", "Casey Nguyen")
    assert snapshot["ballots_cast"] == 2
    report = verify_bundle(session.export_bundle())
    assert report["ok"], report


def test_udev_watch_rule_does_not_mount_or_run_from_udev():
    rules = (ROOT / "os-build" / "overlay" / "etc" / "udev" / "rules.d" / "99-rbo-usb-storage-watch.rules").read_text(
        encoding="utf-8"
    )
    helper = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "rbo-usb-storage-watch.sh").read_text(
        encoding="utf-8"
    )
    data_rules = (ROOT / "os-build" / "overlay" / "etc" / "udev" / "rules.d" / "99-rbo-data.rules").read_text(
        encoding="utf-8"
    )
    assert "RUN+=" not in rules
    assert "SYSTEMD_WANTS" in rules
    assert 'ENV{ID_BUS}=="usb"' in rules
    assert "mount " not in helper
    assert "--enqueue" in helper
    assert "UDISKS_IGNORE" in data_rules
    docs = (ROOT / "docs" / "USB_STORAGE.md").read_text(encoding="utf-8")
    assert "presiding judge" in docs
    assert "Republic Ballot OS" in docs
    assert "RepOS" not in docs
    ui = (ROOT / "ui" / "static" / "index.html").read_text(encoding="utf-8")
    assert "human" not in ui.lower()


def test_corrupted_audit_file_is_quarantined_and_sets_integrity_error(tmp_path):
    persist = tmp_path / "persist"
    persist.mkdir(parents=True)
    audit_path = persist / "usb_audit.json"
    audit_path.write_text("{corrupt json", encoding="utf-8")

    guard = _guard(tmp_path)
    assert guard.integrity_error is not None
    assert guard.quarantined_path is not None
    assert Path(guard.quarantined_path).is_file()
    assert not audit_path.exists()
    assert guard.status()["degraded"] is True

    # Observing a new event must NOT silently overwrite or wipe the quarantined state
    record = guard.observe(_storage_event())
    assert record is not None
    assert not audit_path.exists()
    assert guard.status()["integrity_error"] is not None

    # Tampered hash chain also triggers quarantine + integrity_error
    tmp2 = tmp_path / "tamper"
    g2 = _guard(tmp2)
    g2.observe(_storage_event())
    tamper_path = tmp2 / "persist" / "usb_audit.json"
    data = json.loads(tamper_path.read_text(encoding="utf-8"))
    data["records"][0]["payload"]["serial"] = "TAMPERED_SERIAL"
    tamper_path.write_text(json.dumps(data), encoding="utf-8")

    g3 = _guard(tmp2)
    assert g3.integrity_error is not None
    assert g3.quarantined_path is not None
    assert Path(g3.quarantined_path).is_file()
    assert not tamper_path.exists()


def test_rapid_drive_swap_on_same_port_fires_new_alert(tmp_path):
    guard = _guard(tmp_path)
    first = guard.observe(
        _storage_event(
            id_serial_short="",
            busnum="1",
            devnum="4",
        )
    )
    assert first is not None
    guard.dismiss(first["hash"])
    assert guard.active_alert() is None

    # Identical vendor/product/port/devname with no serial, but new USB devnum from rapid swap
    second = guard.observe(
        _storage_event(
            id_serial_short="",
            busnum="1",
            devnum="5",
        )
    )
    assert second is not None
    assert second["hash"] != first["hash"]
    assert guard.active_alert() is not None
    assert guard.active_alert()["event_id"] == second["hash"]


def test_kiosk_restart_before_open_preserves_and_ingests_without_duplication(tmp_path, monkeypatch):
    # First guard instance observes an unauthorized USB before precinct opens
    guard1 = _guard(tmp_path)
    recorded = guard1.observe(_storage_event())
    assert recorded is not None

    # Simulated kiosk restart: brand-new UsbGuard pointing at the same dirs
    guard2 = _guard(tmp_path)
    assert guard2.active_alert() is not None
    assert guard2.active_alert()["event_id"] == recorded["hash"]
    assert len(guard2.pending_session_records()) == 1

    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    pending = guard2.pending_session_records()
    ingested = [r for r in pending if session.record_usb_event(r) is not None]
    guard2.mark_session_ingested(ingested)

    usb_events = [r for r in session.audit.records if r["event"] == EVENT_BLOCKED]
    assert len(usb_events) == 1

    # Second simulated kiosk restart after ingestion must NOT duplicate the event
    guard3 = _guard(tmp_path)
    assert guard3.pending_session_records() == []
    assert session.record_usb_event(recorded) is None
    usb_events_after = [r for r in session.audit.records if r["event"] == EVENT_BLOCKED]
    assert len(usb_events_after) == 1


def test_verify_bundle_rejects_orphaned_usb_dismissal(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    # Record a dismissal with no preceding unauthorized_usb_blocked
    session.audit.record(
        EVENT_DISMISSED,
        {
            "event_id": "deadbeef" * 8,
            "dismissed_at": "2026-12-30T00:00:00Z",
            "vendor_id": "0781",
            "product_id": "5583",
            "serial": "ORPHAN",
        },
    )
    session.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"] is False
    failed = {c["name"]: c for c in report["checks"] if not c["ok"]}
    assert "usb_dismissal_matches_block" in failed


def test_spool_quarantine_permissions_and_nvme_parent_disk(tmp_path):
    import stat
    from tabulator.usb_guard import parent_disk_name

    assert parent_disk_name("nvme0n1") == "nvme0n1"
    assert parent_disk_name("nvme0n1p1") == "nvme0n1"
    assert parent_disk_name("mmcblk0p2") == "mmcblk0"
    assert parent_disk_name("sdc1") == "sdc"
    assert parent_disk_name("vda3") == "vda"

    # Removable block device with empty id_bus still blocks when not in boot allowlist
    unknown_bus = classify_usb_event(
        {
            "action": "add",
            "subsystem": "block",
            "devtype": "disk",
            "kernel_name": "sdd",
            "id_bus": "",
            "removable": "1",
        },
        boot_disks=["/dev/sdb"],
    )
    assert unknown_bus["decision"] == "block"

    guard = _guard(tmp_path)
    spooled = guard.enqueue_kernel_name("sdc")
    assert spooled.is_file()
    assert stat.S_IMODE(spooled.stat().st_mode) == 0o600
    assert stat.S_IMODE(guard.spool_dir().stat().st_mode) == 0o700

    bad_spool = guard.spool_dir() / "malformed.json"
    bad_spool.write_text("{not valid json", encoding="utf-8")
    guard.poll()
    assert not bad_spool.exists()
    assert (guard.quarantine_dir() / "malformed.json").is_file()
