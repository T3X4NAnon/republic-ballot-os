#!/usr/bin/env python3
"""Generate a deterministic JSON SBOM for a Republic Ballot OS image."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Any


def parse_dpkg_output(raw: str) -> list[dict[str, str]]:
    """Parse tab-separated dpkg-query lines into sorted package entries."""
    packages: list[dict[str, str]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, version, arch = parts[0].strip(), parts[1].strip(), parts[2].strip()
        status = parts[3].strip() if len(parts) >= 4 else "install ok installed"
        if "installed" not in status:
            continue
        packages.append({"name": name, "version": version, "arch": arch})
    packages.sort(key=lambda item: (item["name"], item["arch"], item["version"]))
    return packages


def parse_pip_json(raw: str) -> list[dict[str, str]]:
    """Parse JSON list of Python packages into sorted entries."""
    data = json.loads(raw)
    packages = [
        {"name": str(item["name"]).strip(), "version": str(item["version"]).strip()}
        for item in data
        if item.get("name") and item.get("version")
    ]
    packages.sort(key=lambda item: (item["name"].lower(), item["version"]))
    return packages


def parse_liboqs_pin(pin_path: Path | None) -> dict[str, str]:
    if not pin_path or not pin_path.is_file():
        return {}
    info: dict[str, str] = {}
    for line in pin_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        info[key.strip()] = val.strip().strip('"').strip("'")
    return {
        "version": info.get("LIBOQS_VERSION", ""),
        "sha256": info.get("LIBOQS_SHA256", ""),
    }


def normalize_sha256_hex(value: str | None) -> str:
    digest = str(value or "").strip().lower()
    if not digest:
        return ""
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError("liboqs.so SHA-256 must be a 64-character hex digest")
    return digest


def collect_from_chroot(chroot: Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    d = chr(36)
    dpkg_fmt = f"{d}{{Package}}\t{d}{{Version}}\t{d}{{Architecture}}\t{d}{{Status}}\n"
    dpkg_proc = subprocess.run(
        ["chroot", str(chroot), "dpkg-query", "-W", f"-f={dpkg_fmt}"],
        check=True,
        capture_output=True,
        text=True,
    )
    debian_packages = parse_dpkg_output(dpkg_proc.stdout)

    py_script = (
        "import importlib.metadata as m, json; "
        "items = [{'name': d.metadata['Name'], 'version': d.version} "
        "for d in m.distributions() if d.metadata and d.metadata.get('Name')]; "
        "print(json.dumps(items))"
    )
    py_proc = subprocess.run(
        [
            "chroot",
            str(chroot),
            "/opt/republic-ballot-os/.venv/bin/python",
            "-c",
            py_script,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    python_packages = parse_pip_json(py_proc.stdout)
    return debian_packages, python_packages


def build_sbom(
    *,
    version: str,
    arch: str,
    debian_packages: list[dict[str, str]],
    python_packages: list[dict[str, str]],
    liboqs: dict[str, str] | None = None,
    snapshot_stamp: str = "",
    security_snapshot_stamp: str = "",
    source_date_epoch: int | None = None,
) -> dict[str, Any]:
    liboqs_info = liboqs or {}
    extra_count = 1 if liboqs_info.get("version") else 0
    return {
        "format": "republic-ballot-os-sbom",
        "schema_version": "1.0",
        "product": "Republic Ballot OS",
        "version": version,
        "arch": arch,
        "license": "CC0-1.0",
        "source_date_epoch": source_date_epoch,
        "snapshots": {
            "debian": snapshot_stamp,
            "debian_security": security_snapshot_stamp,
        },
        "liboqs": liboqs_info,
        "summary": {
            "debian_packages": len(debian_packages),
            "python_packages": len(python_packages),
            "total_components": len(debian_packages) + len(python_packages) + extra_count,
        },
        "debian_packages": debian_packages,
        "python_packages": python_packages,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Republic Ballot OS JSON SBOM")
    parser.add_argument("--chroot", type=Path, required=True, help="Path to built chroot")
    parser.add_argument("--version", required=True, help="Release version, e.g. 0.1.3")
    parser.add_argument("--arch", default="amd64", help="Target architecture")
    parser.add_argument("--liboqs-pin", type=Path, default=None, help="Path to os-build/liboqs.pin")
    parser.add_argument(
        "--liboqs-so-sha256",
        default="",
        help="SHA-256 of the staged liboqs.so runtime copied into the live image",
    )
    parser.add_argument("--snapshot-stamp", default="", help="Debian snapshot timestamp")
    parser.add_argument("--security-snapshot-stamp", default="", help="Debian security snapshot timestamp")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON path")
    args = parser.parse_args(argv)

    debian_packages, python_packages = collect_from_chroot(args.chroot)
    sde_raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    sde = int(sde_raw) if sde_raw.isdigit() else None
    liboqs = parse_liboqs_pin(args.liboqs_pin)
    so_sha256 = normalize_sha256_hex(args.liboqs_so_sha256)
    if so_sha256:
        liboqs["so_sha256"] = so_sha256
    sbom = build_sbom(
        version=args.version,
        arch=args.arch,
        debian_packages=debian_packages,
        python_packages=python_packages,
        liboqs=liboqs,
        snapshot_stamp=args.snapshot_stamp,
        security_snapshot_stamp=args.security_snapshot_stamp,
        source_date_epoch=sde,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"wrote SBOM {args.output} "
        f"({sbom['summary']['debian_packages']} Debian, "
        f"{sbom['summary']['python_packages']} Python packages)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
