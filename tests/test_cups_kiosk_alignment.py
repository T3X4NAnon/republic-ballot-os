import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "rbo-usb-peripherals.sh"


def test_kiosk_runtime_user_matches_cups_system_group():
    kiosk = (
        ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / "republic-ballot-kiosk.service"
    ).read_text(encoding="utf-8")
    cups_files = (ROOT / "os-build" / "overlay" / "etc" / "cups" / "cups-files.conf").read_text(encoding="utf-8")
    cupsd = (ROOT / "os-build" / "overlay" / "etc" / "cups" / "cupsd.conf").read_text(encoding="utf-8")
    assert "User=root" in kiosk
    assert "Group=root" in kiosk
    assert "SystemGroup root lpadmin" in cups_files
    assert "DefaultAuthType Basic" in cupsd
    assert "AuthType Default" in cupsd
    assert cupsd.count("AuthType Default") >= 8
    assert "Require user @SYSTEM" in cupsd
    assert "<Limit Create-Job Print-Job Print-URI Validate-Job>" in cupsd


def test_ipp_usb_queue_name_keeps_port_after_long_device_name():
    script = HELPER.read_text(encoding="utf-8")
    start = script.index("sanitize_queue()")
    end = script.index("valid_ipp_usb_port()")
    extracted = "\n".join(
        [
            "sanitize_queue() {",
            script[start + len("sanitize_queue() {") : end],
        ]
    )
    long_name = "HP LaserJet Enterprise Flow MFP M636z Extra Long Name"
    command = (
        extracted
        + f'\necho "$(ipp_usb_queue_name "{long_name}" 60001)"\n'
        + f'echo "$(ipp_usb_queue_name "{long_name}" 60002)"\n'
    )
    result = subprocess.run(["sh", "-c", command], check=True, capture_output=True, text=True)
    first, second = result.stdout.splitlines()
    assert first.endswith("-60001")
    assert second.endswith("-60002")
    assert first != second
    assert len(first) <= 48
    assert len(second) <= 48


def test_cupsd_config_syntax_if_cupsd_is_available(tmp_path):
    cupsd = shutil.which("cupsd")
    if cupsd is None:
        return
    conf = tmp_path / "cupsd.conf"
    files = tmp_path / "cups-files.conf"
    conf.write_text((ROOT / "os-build" / "overlay" / "etc" / "cups" / "cupsd.conf").read_text(encoding="utf-8"), encoding="utf-8")
    files.write_text(
        (ROOT / "os-build" / "overlay" / "etc" / "cups" / "cups-files.conf").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    result = subprocess.run(
        [cupsd, "-t", "-c", str(conf), "-s", str(files)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "CUPS_SERVERROOT": str(tmp_path)},
    )
    # cupsd -t still needs a writable ServerRoot. Accept a clean parse, or a
    # missing runtime directory, but not a cupsd.conf syntax error.
    combined = result.stdout + result.stderr
    assert "Syntax error" not in combined
    assert "Unknown directive" not in combined
