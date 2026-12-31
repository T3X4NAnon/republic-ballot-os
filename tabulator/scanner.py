"""USB SANE scanner backend for production tabulation.

The live tabulator accepts images only from a physical ``scanimage`` device.
If no SANE scanner is attached, scanning fails closed with a hardware error.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from PIL import Image

SCAN_LIST_TIMEOUT = 15
SCAN_TIMEOUT = 120


class ScannerError(RuntimeError):
    """Raised when a physical scan cannot be completed."""


def _reject_option_like(value: str, label: str) -> str:
    if not value or value.startswith("-"):
        raise ScannerError(f"refusing unsafe {label}")
    return value



# `scanimage -L` prints: device `NAME' is a DESCRIPTION
# Only the text between the opening backtick and the closing single quote is
# the device name. Splitting on the backtick alone kept the closing quote and
# the description (for example "airscan:e0:IPP-USB-60000' is a eSCL ..."),
# which scanimage then rejected with "Invalid argument".
_DEVICE_LINE = re.compile(r"^device\s+`([^'`]+)['`](?:\s|$)")


def parse_scanimage_list(output: str) -> list[str]:
    """Return the device names from ``scanimage -L`` output."""
    devices: list[str] = []
    for line in output.splitlines():
        match = _DEVICE_LINE.match(line.strip())
        if match:
            devices.append(match.group(1))
    return devices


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
        try:
            result = subprocess.run(
                ["scanimage", "-L"],
                check=False,
                capture_output=True,
                text=True,
                timeout=SCAN_LIST_TIMEOUT,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError("scanimage -L timed out") from exc
        return parse_scanimage_list(result.stdout)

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
        device = _reject_option_like(self.device or devices[0], "scanner device name")
        command.append(f"--device-name={device}")
        if source:
            command.append(f"--source={_reject_option_like(source, 'scanner source')}")

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as handle:
            try:
                result = subprocess.run(
                    command,
                    check=False,
                    stdout=handle,
                    stderr=subprocess.PIPE,
                    timeout=SCAN_TIMEOUT,
                )
            except subprocess.TimeoutExpired as exc:
                raise ScannerError("scanimage timed out") from exc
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
    try:
        if scanner.available() and scanner.list_devices():
            return "sane"
    except ScannerError:
        return "unavailable"
    return "unavailable"
