"""USB SANE scanner backend with a built-in demo scanner fallback."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from PIL import Image

from tabulator.generate_ballot import generate_ballot

DEFAULT_DECK = Path(__file__).resolve().parents[1] / "demo" / "sample_deck.json"


class ScannerError(RuntimeError):
    """Raised when a physical scan cannot be completed."""


class DemoScanner:
    """Feeds generated sample ballots when no physical scanner is attached."""

    def __init__(self, spec: dict[str, Any], deck_path: str | Path = DEFAULT_DECK) -> None:
        self.spec = spec
        deck = json.loads(Path(deck_path).read_text(encoding="utf-8"))
        self.ballots = deck["ballots"]
        self._index = 0

    def remaining(self) -> int:
        return max(len(self.ballots) - self._index, 0)

    def scan(self, output_path: str | Path) -> dict[str, Any]:
        if self._index >= len(self.ballots):
            self._index = 0
        item = self.ballots[self._index]
        self._index += 1
        image = generate_ballot(
            self.spec,
            item.get("marks", {}),
            fill_style=item.get("fill_style", "filled"),
            marginal_contests=item.get("marginal_contests"),
            output_path=output_path,
        )
        return {
            "mode": "demo",
            "label": item.get("label", f"demo-{self._index}"),
            "path": str(output_path),
            "width": image.width,
            "height": image.height,
        }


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
            raise ScannerError("scanimage is not installed")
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
    return "demo"
