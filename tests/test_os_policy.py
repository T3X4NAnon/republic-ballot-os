import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_os_build_policy_check_passes():
    result = subprocess.run(
        [str(ROOT / "os-build" / "verify-image.sh"), "--policy"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "policy check PASS" in result.stdout


def test_packages_list_omits_network_stack():
    text = (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8")
    for forbidden in ("network-manager", "wpasupplicant", "openssh-server", "bluez"):
        assert forbidden not in text


def test_touchscreen_kiosk_packages_and_xinitrc_flags():
    packages = (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8")
    for required in (
        "xserver-xorg",
        "xserver-xorg-input-libinput",
        "xserver-xorg-input-evdev",
        "x11-xserver-utils",
        "unclutter",
    ):
        assert required in packages
    xinitrc = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    for flag in (
        "xset s off",
        "xset -dpms",
        "xset s noblank",
        "--touch-events=enabled",
        "--disable-pinch",
        "--overscroll-history-navigation=0",
        "--noerrdialogs",
        "--disable-infobars",
        "--disable-session-crashed-bubble",
        "--check-for-update-interval=31536000",
    ):
        assert flag in xinitrc


def test_build_iso_installs_modprobe_dir_and_localhost_hardening():
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    assert 'install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf"' in build
    assert build.count('install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf"') >= 2
    assert 'cp "${BUILD_DIR}/modprobe.d/no-network.conf"' not in build
    app = (ROOT / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'host="127.0.0.1"' in app
    assert "0.0.0.0" not in app
    assert "secrets.token_urlsafe(32)" in app
    assert "127.0.0.1:8080" in app
    assert "localhost:8080" in app
    assert "CORSMiddleware" not in app
    assert (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh").exists()
    assert (ROOT / "os-build" / "RBO_DATA.md").exists()
    rules = (ROOT / "os-build" / "overlay" / "etc" / "udev" / "rules.d" / "99-rbo-data.rules").read_text(encoding="utf-8")
    mount = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "mount-rbo-data.sh").read_text(encoding="utf-8")
    service = (ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / "rbo-data-mount.service").read_text(encoding="utf-8")
    assert "SYSTEMD_WANTS" in rules
    assert "RUN+=" not in rules
    assert "nosuid,nodev,noexec" in mount
    assert "readlink -f" in mount
    assert "RemainAfterExit=yes" not in service


def test_runtime_uses_liboqs_and_hybrid_iso_policy():
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pq_sign = (ROOT / "crypto" / "pq_sign.py").read_text(encoding="utf-8")
    wrapper = (ROOT / "crypto" / "liboqs.py").read_text(encoding="utf-8")
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    pin = (ROOT / "os-build" / "liboqs.pin").read_text(encoding="utf-8")
    assert "dilithium-py" not in requirements
    assert "dilithium-py" not in pyproject
    assert "dilithium_py" not in pq_sign
    assert "from crypto import liboqs" in pq_sign
    assert "ctypes" in wrapper
    assert "ML-DSA-65" in wrapper
    assert "LIBOQS_SHA256=" in pin
    assert "build-liboqs.sh" in build
    assert "liboqs.so" in build
    assert "env -u SOURCE_DATE_EPOCH mksquashfs" in build
    assert "grub-mkrescue" in build
    assert "eltorito.img" not in build
    assert "Fallback ISO" not in build
    assert "20250601T000000Z" not in build
    assert "20261219T143539Z" in build
    assert "20261219T173317Z" in build
    assert "debian-security" in build
    assert "2.4.2-3+deb12u10" in build
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "20250601T000000Z" not in readme
    assert "CVE-2026-34990" in security
    assert "2.4.2-3+deb12u10" in security


def test_production_runtime_has_no_simulated_scanner():
    scanner = (ROOT / "tabulator" / "scanner.py").read_text(encoding="utf-8")
    session = (ROOT / "tabulator" / "session.py").read_text(encoding="utf-8")
    ui_files = list((ROOT / "ui").rglob("*"))
    ui_text = "\n".join(
        path.read_text(encoding="utf-8") for path in ui_files if path.is_file() and path.suffix in {".py", ".js", ".html"}
    )
    for blob in (scanner, session, ui_text):
        assert "DemoScanner" not in blob
        assert "generate_ballot" not in blob
        assert "sample_deck" not in blob
    assert not (ROOT / "tabulator" / "generate_ballot.py").exists()
    assert (ROOT / "tests" / "generate_ballot.py").exists()
