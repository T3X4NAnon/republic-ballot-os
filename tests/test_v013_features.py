"""Tests for Republic Ballot OS v0.1.3 features:
- Single 32 GB USB RBO_DATA auto-provisioning (device safety, single-stick-only rejection, idempotency)
- Persistent RBO_DATA guard for real elections
- Boot-time OS SquashFS SHA-256 & SHA3-256 self-verification (pass/fail)
- Opening Zero Tape OS hash printout and closing bundle metadata
- Automated JSON SBOM generator
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from crypto.verify_bundle import verify_bundle
from tabulator.os_verify import (
    compute_file_hashes,
    read_os_verification_status,
    run_boot_verification,
    verify_squashfs,
)
from tabulator.printer import opening_zero_tape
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
