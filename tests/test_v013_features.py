"""Tests for Republic Ballot OS v0.1.3 features:
- Single 32 GB USB RBO_DATA auto-provisioning (device safety, single-stick-only rejection, idempotency)
- Persistent RBO_DATA guard for real elections
- Boot-time OS SquashFS SHA-256 & SHA3-256 self-verification (pass/fail)
- Opening Zero Tape OS hash printout and closing bundle metadata
- Automated JSON SBOM generator
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

from crypto.verify_bundle import verify_bundle
from tabulator import os_verify
from tabulator.os_verify import (
    compute_file_hashes,
    read_os_verification_status,
    run_boot_verification,
    verify_squashfs,
)
from tabulator.printer import _os_verification_lines, opening_zero_tape
from tabulator import rbo_provision
from tabulator.rbo_provision import (
    detect_boot_disk,
    find_existing_rbo_data,
    classify_rbo_data,
    provision_rbo_data,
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
                "serial": "RBOBOOTSERIAL001",
                "wwn": "0x5000c50012345678",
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
    assert "blkid is required to verify the RBO_DATA label and filesystem type" in helper
    assert '[ -L "${REAL}" ]' not in helper
    assert "blkid -o value -s TYPE" in helper
    assert "mount -t ext4" in helper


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
    snap = sess_ok.open_precinct()
    assert snap["storage_mode"] == "persistent"
    assert "OS SQUASHFS HASH VERIFICATION" in snap["zero_tape"]
    assert "VERIFIED AT BOOT" in snap["zero_tape"]
    assert sha256_hex in snap["zero_tape"]
    assert sha3_hex in snap["zero_tape"]

    # Closing bundle includes os_verification and passes offline verify_bundle
    sess_ok.close_precinct()
    bundle = sess_ok.export_bundle()
    assert bundle["payload"]["os_verification"]["computed_sha256"] == sha256_hex
    assert verify_bundle(bundle)["ok"] is True

    # Failed OS verification must block opening polls even with RBO_DATA
    status_file.write_text(json.dumps({"ok": False, "status": "mismatch"}), encoding="utf-8")
    sess_bad = PrecinctSession(
        spec_path=real_spec_path,
        work_dir=tmp_path / "work3",
        data_dir=data_dir,
        os_verification_path=status_file,
    )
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


def _boot_usb_with_rbo_data():
    data = _sample_lsblk_single_32gb()
    data["blockdevices"][2]["children"].append(
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": "RBO_DATA"}
    )
    return data


def _install_provision_mocks(monkeypatch, lsblk_sequence, *, medium="/dev/sdb1"):
    calls: list[list[str]] = []
    reads = list(lsblk_sequence)

    def fake_read():
        if len(reads) > 1:
            return reads.pop(0)
        return reads[0]

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))

        class Proc:
            returncode = 0
            stdout = ""
            stderr = ""

        return Proc()

    monkeypatch.setattr(rbo_provision, "_read_lsblk", fake_read)
    monkeypatch.setattr(rbo_provision, "_detect_live_medium_source", lambda: medium)
    monkeypatch.setattr(rbo_provision, "_run", fake_run)
    return calls


def _mutating_commands(calls: list[list[str]]) -> list[str]:
    names = []
    for cmd in calls:
        if cmd and cmd[0] in {"sfdisk", "mkfs.ext4"}:
            names.append(cmd[0])
    return names


def test_no_provision_never_invokes_sfdisk_or_mkfs_and_returns_boot_usb_partition(monkeypatch, capsys):
    data = _boot_usb_with_rbo_data()
    data["blockdevices"].append(_second_usb_stick_rbo_data())
    calls = _install_provision_mocks(monkeypatch, [data])

    result = provision_rbo_data(no_provision=True)
    assert result["action"] == "existing"
    assert result["device"] == "/dev/sdb3"
    assert result["boot_disk"] == "/dev/sdb"
    assert "/dev/sdd1" in result["rejected"]
    assert _mutating_commands(calls) == []

    cli_calls = _install_provision_mocks(monkeypatch, [data])
    assert rbo_provision.main(["--print-device", "--no-provision"]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "/dev/sdb3"
    assert "refusing RBO_DATA device /dev/sdd1" in captured.err
    assert _mutating_commands(cli_calls) == []


def test_no_provision_refuses_rbo_data_on_non_boot_disk(monkeypatch):
    data = _sample_lsblk_single_32gb()
    data["blockdevices"].append(_second_usb_stick_rbo_data())
    data["blockdevices"][1]["children"].append(
        {"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 8 * 1024**3, "label": "RBO_DATA"}
    )
    calls = _install_provision_mocks(monkeypatch, [data])
    result = provision_rbo_data(no_provision=True)
    assert result["device"] is None
    assert result["action"] == "none"
    assert set(result["rejected"]) == {"/dev/sdd1", "/dev/sda1"}
    assert _mutating_commands(calls) == []


def test_auto_provision_disabled_values_are_honored_by_mount_helper():
    helper = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh").read_text(encoding="utf-8")
    assert "0|false|no" in helper
    assert "--print-device --no-provision" in helper


def test_detect_boot_disk_rejects_non_usb_or_read_only_medium_source():
    data = _sample_lsblk_single_32gb()
    assert detect_boot_disk(data, medium_source="/dev/sdb1") == "/dev/sdb"

    nvme_medium = _sample_lsblk_single_32gb()
    nvme_medium["blockdevices"][0]["label"] = "RBO_0_1_3"
    nvme_medium["blockdevices"][0]["children"][0]["label"] = "RBO_0_1_3"
    assert detect_boot_disk(nvme_medium, medium_source="/dev/nvme0n1p1") is None

    sata_medium = _sample_lsblk_single_32gb()
    sata_medium["blockdevices"][1]["label"] = "RBO_0_1_3"
    sata_medium["blockdevices"][1]["children"] = [
        {"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 8 * 1024**3, "label": "RBO_0_1_3"}
    ]
    assert detect_boot_disk(sata_medium, medium_source="/dev/sda1") is None

    ro_medium = _sample_lsblk_single_32gb()
    ro_medium["blockdevices"][2]["ro"] = True
    assert detect_boot_disk(ro_medium, medium_source="/dev/sdb1") is None


def test_detect_boot_disk_rejects_medium_source_without_rbo_boot_signature():
    data = _sample_lsblk_single_32gb()
    data["blockdevices"][2]["label"] = "PHOTOS"
    data["blockdevices"][2]["children"][0]["label"] = "PHOTOS"
    assert detect_boot_disk(data, medium_source="/dev/sdb1") is None


def _provision_candidate_pair(*, mutate):
    before = _sample_lsblk_single_32gb()
    after = _sample_lsblk_single_32gb()
    after["blockdevices"][2]["children"].append(
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": ""}
    )
    mutate(after)
    return before, after


def test_mkfs_rejected_if_disk_identity_or_transport_or_ro_changes_after_settle(monkeypatch):
    def serial_changed(after):
        after["blockdevices"][2]["serial"] = "OTHERSTICK999"

    def tran_changed(after):
        after["blockdevices"][2]["tran"] = "sata"

    def became_read_only(after):
        after["blockdevices"][2]["ro"] = True

    def partition_moved(after):
        after["blockdevices"][2]["children"] = [
            child for child in after["blockdevices"][2]["children"] if child["name"] != "sdb3"
        ]
        after["blockdevices"][3]["children"].append(
            {"name": "sdc2", "path": "/dev/sdb3", "type": "part", "size": 28 * 1024**3, "label": ""}
        )

    for mutate in (serial_changed, tran_changed, became_read_only, partition_moved):
        before, after = _provision_candidate_pair(mutate=mutate)
        calls = _install_provision_mocks(monkeypatch, [before, after])
        with pytest.raises(RuntimeError):
            provision_rbo_data()
        assert "mkfs.ext4" not in [cmd[0] for cmd in calls if cmd]
        assert any(cmd and cmd[0] == "sfdisk" for cmd in calls)


def test_os_verify_status_override_ignored_without_dev_flag_or_on_live_boot(tmp_path, monkeypatch):
    forged = tmp_path / "forged.json"
    forged.write_text(
        json.dumps({"ok": True, "status": "verified", "computed_sha256": "a" * 64, "computed_sha3_256": "b" * 64}),
        encoding="utf-8",
    )
    missing_default = tmp_path / "missing-default.json"
    monkeypatch.setattr(os_verify, "DEFAULT_STATUS_PATH", missing_default)
    monkeypatch.setenv("RBO_OS_VERIFY_STATUS", str(forged))
    monkeypatch.delenv("RBO_ALLOW_DEV_OVERRIDES", raising=False)
    monkeypatch.setattr(os_verify, "is_live_boot", lambda live_medium_path=None: False)

    ignored = read_os_verification_status()
    assert ignored["status"] == "not-booted-live"
    assert ignored.get("dev_mode") is True
    assert ignored["ok"] is True

    monkeypatch.setenv("RBO_ALLOW_DEV_OVERRIDES", "1")
    honored = read_os_verification_status()
    assert honored["status"] == "verified"
    assert honored["ok"] is True

    monkeypatch.setattr(os_verify, "is_live_boot", lambda live_medium_path=None: True)
    live = read_os_verification_status()
    assert live["ok"] is False
    assert live["status"] == "missing-status"

    explicit = read_os_verification_status(forged)
    assert explicit["status"] == "verified"


def test_missing_status_fails_closed_on_live_boot(tmp_path, monkeypatch):
    missing_default = tmp_path / "missing-live-status.json"
    monkeypatch.setattr(os_verify, "DEFAULT_STATUS_PATH", missing_default)
    monkeypatch.delenv("RBO_OS_VERIFY_STATUS", raising=False)
    monkeypatch.setattr(os_verify, "is_live_boot", lambda live_medium_path=None: True)
    result = read_os_verification_status()
    assert result["ok"] is False
    assert result["status"] == "missing-status"

    required = read_os_verification_status(require_verified=True)
    assert required["ok"] is False
    assert required["status"] == "missing-status"


def test_write_status_uses_atomic_named_temporary_file(tmp_path, monkeypatch):
    status_path = tmp_path / "rbo-os-verify.json"
    seen: dict[str, str] = {}
    real_named = os_verify.tempfile.NamedTemporaryFile

    def wrapped(*args, **kwargs):
        seen["prefix"] = kwargs.get("prefix", "")
        seen["suffix"] = kwargs.get("suffix", "")
        seen["dir"] = kwargs.get("dir", "")
        seen["delete"] = kwargs.get("delete", True)
        return real_named(*args, **kwargs)

    monkeypatch.setattr(os_verify.tempfile, "NamedTemporaryFile", wrapped)
    os_verify._write_status(status_path, {"ok": True, "status": "verified"})
    assert status_path.is_file()
    payload = json.loads(status_path.read_text(encoding="utf-8"))
    assert payload["status"] == "verified"
    assert seen["prefix"] == ".rbo-os-verify."
    assert seen["suffix"] == ".tmp"
    assert seen["dir"] == str(tmp_path)
    assert seen["delete"] is False
    assert list(tmp_path.glob(".rbo-os-verify.*.tmp")) == []
    assert (status_path.stat().st_mode & 0o777) == 0o644


def test_sbom_records_liboqs_so_sha256(tmp_path, monkeypatch):
    mod = _load_sbom_module()
    so_sha256 = hashlib.sha256(b"staged-liboqs-runtime").hexdigest()
    liboqs = mod.parse_liboqs_pin(ROOT / "os-build" / "liboqs.pin")
    liboqs["so_sha256"] = so_sha256
    sbom = mod.build_sbom(
        version="0.1.3",
        arch="amd64",
        debian_packages=[],
        python_packages=[],
        liboqs=liboqs,
    )
    assert sbom["liboqs"]["sha256"]
    assert sbom["liboqs"]["so_sha256"] == so_sha256

    monkeypatch.setattr(mod, "collect_from_chroot", lambda chroot: ([], []))
    output = tmp_path / "sbom.json"
    rc = mod.main(
        [
            "--chroot",
            str(tmp_path),
            "--version",
            "0.1.3",
            "--liboqs-pin",
            str(ROOT / "os-build" / "liboqs.pin"),
            "--liboqs-so-sha256",
            so_sha256,
            "--output",
            str(output),
        ]
    )
    assert rc == 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["liboqs"]["so_sha256"] == so_sha256
    assert written["liboqs"]["sha256"] == liboqs["sha256"]
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    assert "--liboqs-so-sha256" in build
    assert "chroot" in build and "sha256sum /usr/local/lib/liboqs.so" in build


def test_zero_tape_warns_on_os_verification_failure_states():
    warning = "WARNING: OS VERIFICATION FAILED — DO NOT USE FOR OFFICIAL ELECTION"
    informational = "Live SquashFS self-check runs on the booted ISO image."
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
        assert warning in text
        assert informational not in text

    not_ok = "\n".join(_os_verification_lines({"ok": False, "status": "unknown"}))
    assert warning in not_ok

    dev_lines = "\n".join(_os_verification_lines({"ok": True, "status": "not-booted-live"}))
    assert informational in dev_lines
    assert warning not in dev_lines

    spec = json.loads((ROOT / "demo" / "sample_election.json").read_text(encoding="utf-8"))
    tape = opening_zero_tape(
        spec,
        "ab" * 32,
        "cd" * 32,
        os_verification={"ok": False, "status": "mismatch"},
    )
    assert warning in tape


def test_build_iso_squashfs_heredoc_and_shell_syntax():
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    marker = "<<'PY'\n"
    start = build.find('python3 - "${WORK_DIR}/iso/live/filesystem.squashfs"')
    assert start >= 0
    idx = build.find(marker, start)
    assert idx >= 0
    body = build[idx + len(marker) :]
    end = body.find("\nPY\n")
    assert end >= 0
    ast.parse(body[:end])
    for script in (
        ROOT / "os-build" / "build-iso.sh",
        ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh",
        ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "verify-os-hash.sh",
    ):
        result = subprocess.run(["bash", "-n", str(script)], check=False, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr


def test_sign_bytes_no_longer_takes_deterministic_argument():
    session_src = (ROOT / "tabulator" / "session.py").read_text(encoding="utf-8")
    pq_src = (ROOT / "crypto" / "pq_sign.py").read_text(encoding="utf-8")
    assert "deterministic=True" not in session_src
    assert "deterministic" not in pq_src

