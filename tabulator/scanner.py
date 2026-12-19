"""USB SANE scanner backend for production tabulation.

The live tabulator accepts images only from a physical ``scanimage`` device.
If no SANE scanner is attached, scanning fails closed with a hardware error.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from PIL import Image


class ScannerError(RuntimeError):
    """Raised when a physical scan cannot be completed."""


class SaneScanner:
    """Thin wrapper around ``scanimage`` for USB flatbed and ADF scanners."""

    def __init__(self, device: str | None = None, resolution: int = 100) -> None:
        self.device = device
        self.resolution = resolution

    @staticmethod
    def available() -> bool:
        return shutil.which("scanimage") is not None

    def list_devices(self) -> list[str]:
        if not self.available():
            return []
        result = subprocess.run(
            ["scanimage", "-L"],
            check=False,
            capture_output=True,
            text=True,
        )
        devices = []
        for line in result.stdout.splitlines():
            if line.startswith("device `"):
                devices.append(line.split("`", 2)[1])
        return devices

    def scan(self, output_path: str | Path, *, source: str | None = None) -> dict[str, Any]:
        if not self.available():
            raise ScannerError(
                "scanimage is not installed; attach a SANE USB scanner before scanning ballots"
            )
        devices = self.list_devices()
        if not devices and self.device is None:
            raise ScannerError("no SANE USB scanner detected")

        command = [
            "scanimage",
            "--format=png",
            f"--resolution={self.resolution}",
            "--mode=Gray",
        ]
        device = self.device or devices[0]
        command.extend(["--device-name", device])
        if source:
            command.extend(["--source", source])

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as handle:
            result = subprocess.run(command, check=False, stdout=handle, stderr=subprocess.PIPE)
        if result.returncode != 0 or not path.exists() or path.stat().st_size == 0:
            raise ScannerError(result.stderr.decode("utf-8", errors="replace") or "scanimage failed")
        with Image.open(path) as image:
            width, height = image.size
        return {
            "mode": "sane",
            "device": device,
            "source": source or "default",
            "path": str(path),
            "width": width,
            "height": height,
        }


def detect_scanner_mode() -> str:
    scanner = SaneScanner()
    if scanner.available() and scanner.list_devices():
        return "sane"
    return "unavailable"
