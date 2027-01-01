"""Tests for Republic Ballot OS v0.1.3 features:
- Single USB RBO_DATA auto-provisioning (device safety, single-stick-only rejection, idempotency)
- Persistent RBO_DATA guard for real elections
- Boot-time OS SquashFS SHA-256 & SHA3-256 self-verification (pass/fail)
- Opening Zero Tape OS hash printout and closing bundle metadata
- Automated JSON SBOM generator
- Security audit hardening: no-provision mode, boot-disk identity pinning,
  fail-closed OS verification status, Zero Tape failure warning, and SBOM
  recording of the staged liboqs.so digest
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest

from crypto.verify_bundle import verify_bundle
from tabulator import os_verify
from tabulator import rbo_provision
from tabulator.os_verify import (
    compute_file_hashes,
    read_os_verification_status,
    run_boot_verification,
    verify_squashfs,
)
from tabulator.printer import (
    OS_VERIFICATION_FAILURE_WARNING,
    _os_verification_lines,
    opening_zero_tape,
)
from tabulator.rbo_provision import (
    detect_boot_disk,
    find_existing_rbo_data,
    classify_rbo_data,
    select_provisionable_boot_usb,
)
from tabulator.session import PrecinctSession, SessionError, StorageError

ROOT = Path(__file__).resolve().parents[1]


def _load_sbom_module():
    spec = importlib.util.spec_from_file_location("generate_sbom", ROOT / "os-build" / "generate-sbom.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_lsblk_single_32gb():
    return {
        "blockdevices": [
            {
                "name": "nvme0n1",
                "path": "/dev/nvme0n1",
                "type": "disk",
                "tran": "nvme",
                "ro": False,
                "size": 512 * 1024**3,
                "children": [
                    {"name": "nvme0n1p1", "path": "/dev/nvme0n1p1", "type": "part", "size": 100 * 1024**3, "label": "Windows"},
                ],
            },
            {
                "name": "sda",
                "path": "/dev/sda",
                "type": "disk",
                "tran": "sata",
                "ro": False,
                "size": 1000 * 1024**3,
                "children": [],
            },
            {
                "name": "sdb",
                "path": "/dev/sdb",
                "type": "disk",
                "tran": "usb",
                "ro": False,
                "size": 32 * 1024**3,
                "label": "RBO_0_1_3",
                "children": [
                    {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 1100 * 1024**2, "label": "RBO_0_1_3"},
                    {"name": "sdb2", "path": "/dev/sdb2", "type": "part", "size": 5 * 1024**2, "label": "EFI"},
                ],
            },
            {
                "name": "sdc",
                "path": "/dev/sdc",
                "type": "disk",
                "tran": "usb",
                "ro": False,
                "size": 64 * 1024**3,
                "children": [
                    {"name": "sdc1", "path": "/dev/sdc1", "type": "part", "size": 4 * 1024**3, "label": "PHOTOS"},
                ],
            },
        ]
    }


def test_rbo_provision_selects_only_boot_usb_and_ignores_internal_drives():
    data = _sample_lsblk_single_32gb()
    assert detect_boot_disk(data) == "/dev/sdb"
    assert find_existing_rbo_data(data) is None
    selected = select_provisionable_boot_usb(data, boot_disk_hint="/dev/sdb")
    assert selected is not None
    assert selected["disk"] == "/dev/sdb"
    assert selected["estimated_free_bytes"] > 25 * 1024**3


def test_rbo_provision_refuses_read_only_or_internal_or_already_provisioned():
    # Read-only USB stick must never be provisioned
    ro_data = _sample_lsblk_single_32gb()
    ro_data["blockdevices"][2]["ro"] = True
    assert select_provisionable_boot_usb(ro_data) is None

    # Internal NVMe even with RBO label must never be provisioned
    nvme_only = {
        "blockdevices": [
            {
                "name": "nvme0n1",
                "path": "/dev/nvme0n1",
                "type": "disk",
                "tran": "nvme",
                "ro": False,
                "size": 256 * 1024**3,
                "label": "RBO_0_1_3",
                "children": [],
            }
        ]
    }
    assert select_provisionable_boot_usb(nvme_only) is None

    # Idempotency: if RBO_DATA already exists on boot USB, do not select again
    prov_data = _sample_lsblk_single_32gb()
    prov_data["blockdevices"][2]["children"].append(
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": "RBO_DATA"}
    )
    assert find_existing_rbo_data(prov_data, boot_disk="/dev/sdb") == "/dev/sdb3"
    assert select_provisionable_boot_usb(prov_data, boot_disk_hint="/dev/sdb") is None


def _second_usb_stick_rbo_data():
    return {
        "name": "sdd",
        "path": "/dev/sdd",
        "type": "disk",
        "tran": "usb",
        "ro": False,
        "size": 16 * 1024**3,
        "children": [
            {"name": "sdd1", "path": "/dev/sdd1", "type": "part", "size": 16 * 1024**3, "label": "RBO_DATA"},
        ],
    }


def test_second_usb_stick_labeled_rbo_data_is_rejected_and_never_selected():
    """Security: a second/separate USB stick labeled RBO_DATA must never be used."""
    # Second stick present AND the boot stick already has its own RBO_DATA partition:
    # only the boot stick's own partition is accepted.
    data = _sample_lsblk_single_32gb()
    data["blockdevices"][2]["children"].append(
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": "RBO_DATA"}
    )
    data["blockdevices"].append(_second_usb_stick_rbo_data())
    accepted, rejected = classify_rbo_data(data, boot_disk="/dev/sdb")
    assert accepted == "/dev/sdb3"
    assert rejected == ["/dev/sdd1"]
    assert find_existing_rbo_data(data, boot_disk="/dev/sdb") == "/dev/sdb3"

    # Second stick present but the boot stick has no RBO_DATA yet: the second
    # stick is still rejected, and the boot stick itself is provisioned.
    data2 = _sample_lsblk_single_32gb()
    data2["blockdevices"].append(_second_usb_stick_rbo_data())
    accepted2, rejected2 = classify_rbo_data(data2, boot_disk="/dev/sdb")
    assert accepted2 is None
    assert rejected2 == ["/dev/sdd1"]
    assert find_existing_rbo_data(data2, boot_disk="/dev/sdb") is None
    selected = select_provisionable_boot_usb(data2, boot_disk_hint="/dev/sdb")
    assert selected is not None
    assert selected["disk"] == "/dev/sdb"

    # A whole-disk (no partition table) second stick labeled RBO_DATA is rejected.
    data3 = _sample_lsblk_single_32gb()
    data3["blockdevices"].append(
        {"name": "sde", "path": "/dev/sde", "type": "disk", "tran": "usb", "ro": False,
         "size": 8 * 1024**3, "label": "RBO_DATA", "children": []}
    )
    assert classify_rbo_data(data3, boot_disk="/dev/sdb") == (None, ["/dev/sde"])

    # Internal disk partition labeled RBO_DATA is rejected.
    data4 = _sample_lsblk_single_32gb()
    data4["blockdevices"][1]["children"].append(
        {"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 8 * 1024**3, "label": "RBO_DATA"}
    )
    assert classify_rbo_data(data4, boot_disk="/dev/sdb") == (None, ["/dev/sda1"])

    # If the boot disk cannot be identified, every RBO_DATA volume is rejected.
    assert classify_rbo_data(data, boot_disk=None)[0] is None
    assert find_existing_rbo_data(data, boot_disk=None) is None


def test_provisioning_targets_only_the_identified_boot_usb_drive():
    data = _sample_lsblk_single_32gb()
    # No boot disk identified -> nothing may be provisioned.
    assert select_provisionable_boot_usb(data, boot_disk_hint=None) is None
    # A hint pointing at another USB drive must never provision that drive.
    assert select_provisionable_boot_usb(data, boot_disk_hint="/dev/sdc") is None
    assert select_provisionable_boot_usb(data, boot_disk_hint="/dev/sdb")["disk"] == "/dev/sdb"


def test_mount_helper_has_no_label_fallback_to_other_sticks():
    helper = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh").read_text(encoding="utf-8")
    assert "blkid -L" not in helper
    assert "/dev/disk/by-label/" not in helper
    assert "tabulator.rbo_provision --print-device" in helper
    assert "--no-provision" in helper
    assert "RBO_AUTO_PROVISION" in helper
    assert "blkid is required" in helper
    assert 'blkid -o value -s TYPE' in helper
    assert "mount -t ext4" in helper
    assert '[ -L "${REAL}" ]' not in helper


def test_boot_hash_verification_pass_and_fail(tmp_path):
    sq = tmp_path / "filesystem.squashfs"
    sq.write_bytes(b"republic-ballot-os-squashfs-test-payload" * 1024)
    digests = compute_file_hashes(sq)
    manifest = {
        "version": "0.1.3",
        "file": "filesystem.squashfs",
        "bytes": digests["bytes"],
        "sha256": digests["sha256"],
        "sha3_256": digests["sha3_256"],
    }
    m_initrd = tmp_path / "expected-squashfs.json"
    m_medium = tmp_path / "squashfs-manifest.json"
    m_initrd.write_text(json.dumps(manifest), encoding="utf-8")
    m_medium.write_text(json.dumps(manifest), encoding="utf-8")
    status_out = tmp_path / "rbo-os-verify.json"

    ok_res = run_boot_verification(
        manifest_paths=(m_initrd, m_medium),
        squashfs_paths=(sq,),
        status_path=status_out,
    )
    assert ok_res["ok"] is True
    assert ok_res["status"] == "verified"
    assert ok_res["computed_sha256"] == digests["sha256"]
    assert ok_res["computed_sha3_256"] == digests["sha3_256"]
    assert read_os_verification_status(status_out)["status"] == "verified"

    # Tamper a single byte -> must fail closed
    sq.write_bytes(b"X" + sq.read_bytes()[1:])
    bad_res = verify_squashfs(sq, manifest)
    assert bad_res["ok"] is False
    assert bad_res["status"] == "mismatch"

    # Manifest disagreement between initramfs and live medium -> must fail closed
    bad_manifest = dict(manifest, sha256="0" * 64)
    m_medium.write_text(json.dumps(bad_manifest), encoding="utf-8")
    disagree = run_boot_verification(
        manifest_paths=(m_initrd, m_medium),
        squashfs_paths=(sq,),
        status_path=status_out,
    )
    assert disagree["ok"] is False
    assert disagree["status"] == "manifest-mismatch"


def test_zero_tape_prints_os_hashes_and_real_election_requires_rbo_data(tmp_path):
    status_file = tmp_path / "rbo-os-verify.json"
    sha256_hex = hashlib.sha256(b"os-img").hexdigest()
    sha3_hex = hashlib.sha3_256(b"os-img").hexdigest()
    status_file.write_text(
        json.dumps({
            "ok": True,
            "status": "verified",
            "computed_sha256": sha256_hex,
            "computed_sha3_256": sha3_hex,
        }),
        encoding="utf-8",
    )

    # Real election spec (non-sample election_id) must require RBO_DATA
    sample_spec = json.loads((ROOT / "demo" / "sample_election.json").read_text(encoding="utf-8"))
    real_spec = dict(sample_spec, election_id="bosque-county-2026-general")
    real_spec_path = tmp_path / "real_election.json"
    real_spec_path.write_text(json.dumps(real_spec), encoding="utf-8")

    sess_no_data = PrecinctSession(
        spec_path=real_spec_path,
        work_dir=tmp_path / "work1",
        data_dir=None,
        os_verification_path=status_file,
    )
    sess_no_data.data_root = None
    assert sess_no_data.require_data is True
    sess_no_data.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    with pytest.raises(StorageError):
        sess_no_data.open_precinct()

    # With RBO_DATA mounted, real election opens and prints OS hashes on Zero Tape
    data_dir = tmp_path / "rbo_data"
    sess_ok = PrecinctSession(
        spec_path=real_spec_path,
        work_dir=tmp_path / "work2",
        data_dir=data_dir,
        os_verification_path=status_file,
    )
    sess_ok.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    snap = sess_ok.open_precinct()
    assert snap["storage_mode"] == "persistent"
    assert "OS SQUASHFS HASH VERIFICATION" in snap["zero_tape"]
    assert "VERIFIED AT BOOT" in snap["zero_tape"]
    assert sha256_hex in snap["zero_tape"]
    assert sha3_hex in snap["zero_tape"]

    # Closing bundle includes os_verification and passes offline verify_bundle
    sess_ok.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = sess_ok.export_bundle()
    assert bundle["payload"]["os_verification"]["computed_sha256"] == sha256_hex
    assert verify_bundle(bundle)["ok"] is True

    # Failed OS verification must block opening polls even with RBO_DATA
    status_file.write_text(json.dumps({"ok": False, "status": "mismatch"}), encoding="utf-8")
    sess_bad = PrecinctSession(
        spec_path=real_spec_path,
        work_dir=tmp_path / "work3",
        data_dir=tmp_path / "rbo_data_bad",
        os_verification_path=status_file,
    )
    sess_bad.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    with pytest.raises(SessionError):
        sess_bad.open_precinct()


def test_sbom_generator_deterministic():
    mod = _load_sbom_module()
    dpkg_raw = "zlib1g\t1:1.2.13\tamd64\tinstall ok installed\ncups\t2.4.2-3+deb12u11\tamd64\tinstall ok installed\nremovedpkg\t1.0\tamd64\tdeinstall ok config-files\n"
    pip_raw = json.dumps([{"name": "uvicorn", "version": "0.58.0"}, {"name": "fastapi", "version": "0.168.3"}])
    deb = mod.parse_dpkg_output(dpkg_raw)
    py = mod.parse_pip_json(pip_raw)
    liboqs = mod.parse_liboqs_pin(ROOT / 'os-build' / 'liboqs.pin')
    sbom = mod.build_sbom(
        version="0.1.3",
        arch="amd64",
        debian_packages=deb,
        python_packages=py,
        liboqs=liboqs,
        snapshot_stamp="20261219T143539Z",
        security_snapshot_stamp="20261219T173317Z",
        source_date_epoch=1767225600,
    )
    assert sbom["summary"]["debian_packages"] == 2
    assert sbom["summary"]["python_packages"] == 2
    assert sbom["summary"]["total_components"] == 5
    assert [p["name"] for p in sbom["debian_packages"]] == ["cups", "zlib1g"]
    assert [p["name"] for p in sbom["python_packages"]] == ["fastapi", "uvicorn"]
    assert sbom["liboqs"]["version"] == "0.17.0"


def _provisioned_boot_usb(*, with_rbo_data: bool = False, extra_devices: list | None = None):
    data = _sample_lsblk_single_32gb()
    boot = data["blockdevices"][2]
    boot["serial"] = "RBOBOOTSERIAL"
    boot["wwn"] = "0x5000c500rbo"
    if with_rbo_data:
        boot["children"].append(
            {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": "RBO_DATA"}
        )
    if extra_devices:
        data["blockdevices"].extend(extra_devices)
    return data


def _after_append_lsblk(before: dict, *, serial: str | None = None, tran: str | None = None, ro: bool | None = None):
    after = json.loads(json.dumps(before))
    boot = after["blockdevices"][2]
    if serial is not None:
        boot["serial"] = serial
    if tran is not None:
        boot["tran"] = tran
    if ro is not None:
        boot["ro"] = ro
    boot["children"].append(
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": None}
    )
    return after


class _ProvisionHarness:
    def __init__(self, before: dict, after: dict | None = None, medium: str | None = "/dev/sdb1"):
        self.before = before
        self.after = after if after is not None else before
        self.medium = medium
        self.lsblk_reads = 0
        self.commands: list[list[str]] = []

    def read_lsblk(self):
        self.lsblk_reads += 1
        return self.before if self.lsblk_reads == 1 else self.after

    def detect_medium(self):
        return self.medium

    def run(self, cmd, **kwargs):
        self.commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def invoked(self, name: str) -> bool:
        return any(cmd and cmd[0] == name for cmd in self.commands)


def _install_provision_harness(monkeypatch, harness: _ProvisionHarness) -> None:
    monkeypatch.setattr(rbo_provision, "_read_lsblk", harness.read_lsblk)
    monkeypatch.setattr(rbo_provision, "_detect_live_medium_source", harness.detect_medium)
    monkeypatch.setattr(rbo_provision, "_run", harness.run)


def test_detect_boot_disk_requires_usb_writable_signed_medium_source():
    data = _provisioned_boot_usb()
    assert detect_boot_disk(data, medium_source="/dev/sdb1") == "/dev/sdb"

    nvme_medium = _provisioned_boot_usb()
    assert detect_boot_disk(nvme_medium, medium_source="/dev/nvme0n1p1") is None

    sata_medium = _provisioned_boot_usb()
    assert detect_boot_disk(sata_medium, medium_source="/dev/sda") is None

    read_only = _provisioned_boot_usb()
    read_only["blockdevices"][2]["ro"] = True
    assert detect_boot_disk(read_only, medium_source="/dev/sdb1") is None

    unsigned = _provisioned_boot_usb()
    unsigned["blockdevices"][2]["label"] = None
    unsigned["blockdevices"][2]["children"][0]["label"] = "UNTITLED"
    unsigned["blockdevices"][2]["children"][1]["label"] = "EFI"
    assert detect_boot_disk(unsigned, medium_source="/dev/sdb1") is None

    other_usb = _provisioned_boot_usb()
    assert detect_boot_disk(other_usb, medium_source="/dev/sdc1") is None


def test_no_provision_never_invokes_sfdisk_or_mkfs_and_keeps_boot_usb_partition(monkeypatch, capsys):
    existing = _provisioned_boot_usb(with_rbo_data=True, extra_devices=[_second_usb_stick_rbo_data()])
    harness = _ProvisionHarness(existing)
    _install_provision_harness(monkeypatch, harness)

    result = rbo_provision.provision_rbo_data(allow_provision=False)
    captured = capsys.readouterr()
    assert result["action"] == "existing"
    assert result["device"] == "/dev/sdb3"
    assert "/dev/sdd1" in result["rejected"]
    assert "refusing RBO_DATA device /dev/sdd1" in captured.err
    assert harness.invoked("sfdisk") is False
    assert harness.invoked("mkfs.ext4") is False

    harness_cli = _ProvisionHarness(existing)
    _install_provision_harness(monkeypatch, harness_cli)
    rc = rbo_provision.main(["--no-provision", "--print-device"])
    printed = capsys.readouterr()
    assert rc == 0
    assert printed.out.strip() == "/dev/sdb3"
    assert harness_cli.invoked("sfdisk") is False
    assert harness_cli.invoked("mkfs.ext4") is False


def test_no_provision_refuses_rbo_data_on_non_boot_disk(monkeypatch, capsys):
    data = _provisioned_boot_usb(with_rbo_data=False, extra_devices=[_second_usb_stick_rbo_data()])
    harness = _ProvisionHarness(data)
    _install_provision_harness(monkeypatch, harness)

    result = rbo_provision.provision_rbo_data(allow_provision=False)
    captured = capsys.readouterr()
    assert result["action"] == "none"
    assert result["device"] is None
    assert result["rejected"] == ["/dev/sdd1"]
    assert "refusing RBO_DATA device /dev/sdd1" in captured.err
    assert harness.invoked("sfdisk") is False
    assert harness.invoked("mkfs.ext4") is False

    harness_cli = _ProvisionHarness(data)
    _install_provision_harness(monkeypatch, harness_cli)
    rc = rbo_provision.main(["--no-provision", "--print-device"])
    printed = capsys.readouterr()
    assert rc == 0
    assert printed.out.strip() == ""
    assert harness_cli.invoked("sfdisk") is False
    assert harness_cli.invoked("mkfs.ext4") is False


def test_mount_helper_passes_no_provision_when_auto_provision_disabled():
    helper = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh").read_text(encoding="utf-8")
    start = helper.index("auto_provision_disabled()")
    end = helper.index("# Mountpoint must be an absolute path", start)
    function_src = helper[start:end]
    for value, expected in (
        ("0", "disabled"),
        ("false", "disabled"),
        ("FALSE", "disabled"),
        ("no", "disabled"),
        ("No", "disabled"),
        ("1", "enabled"),
        ("true", "enabled"),
        ("", "enabled"),
    ):
        script = (
            "AUTO_PROVISION=\"$1\"\n"
            + function_src
            + "\nif auto_provision_disabled; then echo disabled; else echo enabled; fi\n"
        )
        proc = subprocess.run(
            ["sh", "-c", script, "sh", value],
            check=True,
            capture_output=True,
            text=True,
        )
        assert proc.stdout.strip() == expected, value
    assert 'python -m tabulator.rbo_provision --print-device --no-provision' in helper


def test_provision_rejects_mkfs_when_boot_disk_identity_or_transport_changes(monkeypatch):
    before = _provisioned_boot_usb()

    identity_changed = _ProvisionHarness(before, after=_after_append_lsblk(before, serial="OTHERSTICK"))
    _install_provision_harness(monkeypatch, identity_changed)
    with pytest.raises(RuntimeError, match="hardware identity changed"):
        rbo_provision.provision_rbo_data(allow_provision=True)
    assert identity_changed.invoked("sfdisk") is True
    assert identity_changed.invoked("mkfs.ext4") is False

    tran_changed = _ProvisionHarness(before, after=_after_append_lsblk(before, tran="sata"))
    _install_provision_harness(monkeypatch, tran_changed)
    with pytest.raises(RuntimeError, match="TRAN=usb"):
        rbo_provision.provision_rbo_data(allow_provision=True)
    assert tran_changed.invoked("mkfs.ext4") is False

    ro_changed = _ProvisionHarness(before, after=_after_append_lsblk(before, ro=True))
    _install_provision_harness(monkeypatch, ro_changed)
    with pytest.raises(RuntimeError, match="read-only"):
        rbo_provision.provision_rbo_data(allow_provision=True)
    assert ro_changed.invoked("mkfs.ext4") is False


def test_provision_formats_only_after_pinned_identity_is_reverified(monkeypatch):
    before = _provisioned_boot_usb()
    after = _after_append_lsblk(before)
    harness = _ProvisionHarness(before, after=after)
    _install_provision_harness(monkeypatch, harness)
    result = rbo_provision.provision_rbo_data(allow_provision=True)
    assert result["action"] == "provisioned"
    assert result["device"] == "/dev/sdb3"
    assert harness.invoked("sfdisk") is True
    assert harness.invoked("mkfs.ext4") is True
    mkfs = next(cmd for cmd in harness.commands if cmd[0] == "mkfs.ext4")
    assert mkfs[-1] == "/dev/sdb3"


def test_os_verify_status_override_requires_dev_opt_in_and_is_ignored_on_live_boot(tmp_path, monkeypatch):
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps({"ok": True, "status": "verified", "computed_sha256": "ab" * 32}), encoding="utf-8")
    missing_default = tmp_path / "missing-status.json"
    monkeypatch.setattr(os_verify, "DEFAULT_STATUS_PATH", missing_default)
    monkeypatch.setenv("RBO_OS_VERIFY_STATUS", str(forged))

    monkeypatch.setattr(os_verify, "is_live_booted_iso", lambda: False)
    monkeypatch.delenv("RBO_ALLOW_DEV_OVERRIDES", raising=False)
    ignored = read_os_verification_status()
    assert ignored["status"] == "not-booted-live"
    assert ignored["ok"] is True

    monkeypatch.setenv("RBO_ALLOW_DEV_OVERRIDES", "1")
    allowed = read_os_verification_status()
    assert allowed["status"] == "verified"
    assert allowed["ok"] is True

    monkeypatch.setattr(os_verify, "is_live_booted_iso", lambda: True)
    live_ignored = read_os_verification_status()
    assert live_ignored["ok"] is False
    assert live_ignored["status"] == "missing-status"


def test_missing_status_fails_closed_on_live_boot(tmp_path, monkeypatch):
    missing_default = tmp_path / "missing-status.json"
    monkeypatch.setattr(os_verify, "DEFAULT_STATUS_PATH", missing_default)
    monkeypatch.delenv("RBO_OS_VERIFY_STATUS", raising=False)
    monkeypatch.setattr(os_verify, "is_live_booted_iso", lambda: True)
    result = read_os_verification_status()
    assert result["ok"] is False
    assert result["status"] == "missing-status"

    monkeypatch.setattr(os_verify, "is_live_booted_iso", lambda: False)
    dev_result = read_os_verification_status()
    assert dev_result["ok"] is True
    assert dev_result["status"] == "not-booted-live"
    required = read_os_verification_status(require_verified=True)
    assert required["ok"] is False
    assert required["status"] == "missing-status"


def test_write_status_uses_atomic_named_temporary_file(tmp_path, monkeypatch):
    seen: dict[str, object] = {}
    real_named = tempfile.NamedTemporaryFile

    def _wrapper(*args, **kwargs):
        seen["args"] = args
        seen["kwargs"] = kwargs
        return real_named(*args, **kwargs)

    monkeypatch.setattr(os_verify.tempfile, "NamedTemporaryFile", _wrapper)
    dest = tmp_path / "rbo-os-verify.json"
    os_verify._write_status(dest, {"ok": True, "status": "verified"})
    assert dest.is_file()
    payload = json.loads(dest.read_text(encoding="utf-8"))
    assert payload["status"] == "verified"
    kwargs = seen["kwargs"]
    assert kwargs["prefix"] == ".rbo-os-verify."
    assert kwargs["suffix"] == ".tmp"
    assert kwargs["delete"] is False
    assert Path(str(kwargs["dir"])) == tmp_path
    leftovers = [path for path in tmp_path.iterdir() if path.suffix == ".tmp" or path.name.endswith(".tmp")]
    assert leftovers == []
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644
    assert not dest.with_suffix(".tmp").exists()


def test_zero_tape_warns_on_os_verification_failure_states():
    for status in (
        "mismatch",
        "manifest-mismatch",
        "invalid-manifest",
        "missing-manifest",
        "missing-squashfs",
        "missing-status",
        "error",
    ):
        lines = _os_verification_lines({"ok": False, "status": status})
        text = "\n".join(lines)
        assert OS_VERIFICATION_FAILURE_WARNING in text
        assert "Live SquashFS self-check runs on the booted ISO image." not in text

    not_ok = _os_verification_lines({"ok": False, "status": "verified"})
    assert OS_VERIFICATION_FAILURE_WARNING in "\n".join(not_ok)

    info = _os_verification_lines({"ok": True, "status": "not-booted-live"})
    info_text = "\n".join(info)
    assert "Live SquashFS self-check runs on the booted ISO image." in info_text
    assert OS_VERIFICATION_FAILURE_WARNING not in info_text

    spec = json.loads((ROOT / "demo" / "sample_election.json").read_text(encoding="utf-8"))
    tape = opening_zero_tape(
        spec,
        "ab" * 32,
        "cd" * 32,
        os_verification={"ok": False, "status": "mismatch"},
    )
    assert OS_VERIFICATION_FAILURE_WARNING in tape
    assert "DO NOT USE FOR OFFICIAL ELECTION" in tape


def test_sbom_records_liboqs_so_sha256(tmp_path, monkeypatch):
    mod = _load_sbom_module()
    monkeypatch.setattr(
        mod,
        "collect_from_chroot",
        lambda chroot: (
            [{"name": "cups", "version": "2.4.2-3+deb12u11", "arch": "amd64"}],
            [{"name": "fastapi", "version": "0.168.3"}],
        ),
    )
    digest = hashlib.sha256(b"staged-liboqs.so").hexdigest()
    output = tmp_path / "sbom.json"
    rc = mod.main(
        [
            "--chroot",
            str(tmp_path),
            "--version",
            "0.1.3",
            "--arch",
            "amd64",
            "--liboqs-pin",
            str(ROOT / "os-build" / "liboqs.pin"),
            "--liboqs-so-sha256",
            digest,
            "--output",
            str(output),
        ]
    )
    assert rc == 0
    sbom = json.loads(output.read_text(encoding="utf-8"))
    assert sbom["liboqs"]["so_sha256"] == digest
    assert sbom["liboqs"]["sha256"]
    assert sbom["liboqs"]["version"] == "0.17.0"


def test_session_sign_bytes_omits_dead_deterministic_argument():
    session_src = (ROOT / "tabulator" / "session.py").read_text(encoding="utf-8")
    assert "deterministic=True" not in session_src
    assert "sign_bytes(self.secret_key, payload_bytes)" in session_src


def test_build_iso_squashfs_manifest_heredoc_compiles():
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    marker = "python3 - \"${WORK_DIR}/iso/live/filesystem.squashfs\""
    start = build.index(marker)
    heredoc = build[start:]
    body_start = heredoc.index("<<'PY'\n") + len("<<'PY'\n")
    body_end = heredoc.index("\nPY\n", body_start)
    source = heredoc[body_start:body_end]
    compile(source, "squashfs-manifest-heredoc", "exec")
    assert "+ '\\n'" in source
    for script in (
        ROOT / "os-build" / "build-iso.sh",
        ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh",
        ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "verify-os-hash.sh",
        ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "rbo-usb-storage-watch.sh",
        ROOT / "os-build" / "verify-image.sh",
        ROOT / "os-build" / "build-liboqs.sh",
    ):
        proc = subprocess.run(["bash", "-n", str(script)], check=False, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
