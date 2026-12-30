import subprocess

from PIL import Image

from tabulator.printer import PRINT_TIMEOUT, emit_receipt
from tabulator.scanner import SCAN_LIST_TIMEOUT, SCAN_TIMEOUT, SaneScanner, ScannerError


def test_scanimage_uses_equals_options_and_timeouts(monkeypatch, tmp_path):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[:2] == ["scanimage", "-L"]:
            return subprocess.CompletedProcess(command, 0, stdout="device `usb:001` is a scanner\n", stderr="")
        Image.new("L", (10, 12), 255).save(kwargs["stdout"], format="PNG")
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("tabulator.scanner.shutil.which", lambda name: "/usr/bin/scanimage")
    monkeypatch.setattr("tabulator.scanner.subprocess.run", fake_run)

    scanner = SaneScanner()
    result = scanner.scan(tmp_path / "ballot.png", source="ADF")
    assert result["device"] == "usb:001"
    assert result["width"] == 10
    assert result["height"] == 12
    list_command, list_kwargs = calls[0]
    scan_command, scan_kwargs = calls[1]
    assert list_command == ["scanimage", "-L"]
    assert list_kwargs["timeout"] == SCAN_LIST_TIMEOUT
    assert "--device-name=usb:001" in scan_command
    assert "--source=ADF" in scan_command
    assert scan_kwargs["timeout"] == SCAN_TIMEOUT


def test_scanimage_rejects_option_like_device_and_source(monkeypatch, tmp_path):
    monkeypatch.setattr("tabulator.scanner.shutil.which", lambda name: "/usr/bin/scanimage")
    monkeypatch.setattr(
        "tabulator.scanner.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="device `usb:001` is a scanner\n", stderr=""
        ),
    )
    scanner = SaneScanner(device="-V")
    try:
        scanner.scan(tmp_path / "ballot.png")
        raise AssertionError("option-like device name must fail closed")
    except ScannerError as exc:
        assert "unsafe" in str(exc)

    scanner = SaneScanner()
    try:
        scanner.scan(tmp_path / "ballot.png", source="-x")
        raise AssertionError("option-like source must fail closed")
    except ScannerError as exc:
        assert "unsafe" in str(exc)


def test_lp_uses_double_dash_and_timeout(monkeypatch, tmp_path):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, stdout="printed", stderr="")

    monkeypatch.setattr("tabulator.printer.shutil.which", lambda name: "/usr/bin/lp")
    monkeypatch.setattr("tabulator.printer.subprocess.run", fake_run)
    receipt = tmp_path / "tape.txt"
    result = emit_receipt("ZERO TAPE", receipt, printer="rbo-usb")
    assert result["printed"] is True
    assert captured["command"][:3] == ["lp", "-d", "rbo-usb"]
    assert captured["command"][-2] == "--"
    assert captured["command"][-1] == str(receipt)
    assert captured["kwargs"]["timeout"] == PRINT_TIMEOUT


def test_lp_timeout_does_not_raise(monkeypatch, tmp_path):
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr("tabulator.printer.shutil.which", lambda name: "/usr/bin/lp" if name == "lp" else None)
    monkeypatch.setattr("tabulator.printer.subprocess.run", fake_run)
    result = emit_receipt("ZERO TAPE", tmp_path / "tape.txt")
    assert result["printed"] is False
    assert result["detail"] == "lp timed out"
