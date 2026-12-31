"""Regression tests for the v0.1.4 real-hardware scanner and zero-tape fixes."""

import subprocess

from tabulator import printer
from tabulator.scanner import parse_scanimage_list


def test_scanimage_list_extracts_only_ipp_usb_airscan_device_name():
    output = (
        "device `airscan:e0:IPP-USB-60000' is a eSCL IPP-USB-60000 ip=127.0.0.1\n"
    )
    assert parse_scanimage_list(output) == ["airscan:e0:IPP-USB-60000"]


def test_scanimage_list_handles_multiple_devices_and_noise():
    output = (
        "device `airscan:e0:IPP-USB-60000' is a eSCL IPP-USB-60000 ip=127.0.0.1\n"
        "device `hpaio:/usb/DeskJet_2900_series?serial=ABC' is a HP DeskJet all-in-one\n"
        "\n"
    )
    assert parse_scanimage_list(output) == [
        "airscan:e0:IPP-USB-60000",
        "hpaio:/usb/DeskJet_2900_series?serial=ABC",
    ]
    assert parse_scanimage_list("No scanners were identified.\n") == []


def test_zero_tape_uses_queue_when_no_default_destination(monkeypatch, tmp_path):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[:2] == ["lpstat", "-d"]:
            return subprocess.CompletedProcess(command, 1, stdout="no system default destination\n", stderr="")
        if command[:2] == ["lpstat", "-a"]:
            return subprocess.CompletedProcess(command, 0, stdout="rbo-IPP-USB-60000-60000 accepting requests\n", stderr="")
        if command[0] == "lpstat":
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="request id is rbo-IPP-USB-60000-60000-1 (1 file(s))\n", stderr="")

    monkeypatch.setattr(printer.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(printer.subprocess, "run", fake_run)
    monkeypatch.setattr(printer, "JOB_WAIT_SECONDS", 0)
    result = printer.emit_receipt("ZERO TAPE", tmp_path / "zero_tape.txt")
    lp_calls = [c for c in calls if c[0] == "lp"]
    assert lp_calls and lp_calls[0][:3] == ["lp", "-d", "rbo-IPP-USB-60000-60000"]
    assert ["lpadmin", "-d", "rbo-IPP-USB-60000-60000"] in calls


def test_zero_tape_reports_when_no_printer_queue_exists(monkeypatch, tmp_path):
    def fake_run(command, **kwargs):
        if command[:2] == ["lpstat", "-d"]:
            return subprocess.CompletedProcess(command, 1, stdout="no system default destination\n", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(printer.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(printer.subprocess, "run", fake_run)
    result = printer.emit_receipt("ZERO TAPE", tmp_path / "zero_tape.txt")
    assert result["printed"] is False
    assert "no CUPS printer queue" in result["detail"]
