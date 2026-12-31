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
    listed = {
        line.strip()
        for line in (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    for forbidden in (
        "network-manager",
        "wpasupplicant",
        "openssh-server",
        "bluez",
        "cups-browsed",
        "avahi-daemon",
        "hplip",
        "wget",
    ):
        assert forbidden not in listed


def test_offline_scanner_and_printer_driver_packages():
    packages = (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8")
    for required in (
        "sane-utils",
        "libsane1",
        "libsane-common",
        "sane-airscan",
        "libsane-hpaio",
        "ipp-usb",
        "cups",
        "cups-client",
        "cups-filters",
        "openprinting-ppds",
        "foomatic-db-compressed-ppds",
        "printer-driver-gutenprint",
        "printer-driver-hpcups",
        "printer-driver-postscript-hp",
        "printer-driver-brlaser",
        "printer-driver-splix",
        "printer-driver-pxljr",
        "printer-driver-foo2zjs",
        "printer-driver-escpr",
        "printer-driver-c2esp",
        "printer-driver-m2300w",
        "printer-driver-min12xxw",
        "printer-driver-pnm2ppa",
        "printer-driver-ptouch",
        "printer-driver-sag-gdi",
        "printer-driver-fujixerox",
        "printer-driver-oki",
    ):
        assert required in packages
    hardware = (ROOT / "docs" / "HARDWARE.md").read_text(encoding="utf-8")
    assert "ipp-usb" in hardware
    assert "sane-airscan" in hardware
    assert "HP" in hardware
    assert "Brother" in hardware
    cupsd = (ROOT / "os-build" / "overlay" / "etc" / "cups" / "cupsd.conf").read_text(encoding="utf-8")
    assert "Listen 127.0.0.1:631" in cupsd
    assert "Listen /run/cups/cups.sock" in cupsd
    assert "Listen localhost:631" not in cupsd
    assert "Browsing Off" in cupsd
    assert "WebInterface No" in cupsd
    cups_files = (ROOT / "os-build" / "overlay" / "etc" / "cups" / "cups-files.conf").read_text(encoding="utf-8")
    assert "FileDevice No" in cups_files
    socket_dropin = (
        ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / "cups.socket.d" / "localhost.conf"
    ).read_text(encoding="utf-8")
    assert "\nListenStream=\n" in socket_dropin
    assert "ListenStream=127.0.0.1:631" in socket_dropin
    helper = (ROOT / "os-build" / "overlay" / "usr" / "local" / "sbin" / "rbo-usb-peripherals.sh").read_text(
        encoding="utf-8"
    )
    assert "flock -w 30" in helper
    assert "sanitize_airscan_name" in helper
    assert "valid_ipp_usb_port" in helper
    assert "valid_local_ipp_uri" in helper
    assert "ipp://127.0.0.1:" in helper
    assert "chmod 0644" in helper
    assert "CVE-2026-34990" in hardware
    assert "DLA-4952-1" in hardware
    assert "do not close" in hardware
    assert "2.4.2-3+deb12u10" in hardware
    assert "2.4.2-3+deb12u11" in hardware
    assert "20261219T143539Z" in hardware
    assert "20261219T173317Z" in hardware
    assert "20250601T000000Z" not in hardware
    assert "AuthType Default" in cupsd
    assert "DefaultAuthType Basic" in cupsd
    assert "AuthType Default" in cupsd
    assert "SystemGroup root lpadmin" in cups_files
    kiosk = (
        ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / "republic-ballot-kiosk.service"
    ).read_text(encoding="utf-8")
    assert "User=root" in kiosk
    assert "Group=root" in kiosk
    assert "ipp_usb_queue_name" in helper
    udev = (ROOT / "os-build" / "overlay" / "etc" / "udev" / "rules.d" / "99-rbo-usb-peripherals.rules").read_text(
        encoding="utf-8"
    )
    assert "070104" not in udev
    ipp = (ROOT / "os-build" / "overlay" / "etc" / "ipp-usb" / "ipp-usb.conf").read_text(encoding="utf-8")
    assert "dns-sd = disable" in ipp
    assert "interface = loopback" in ipp
    airscan = (ROOT / "os-build" / "overlay" / "etc" / "sane.d" / "airscan.conf").read_text(encoding="utf-8")
    assert "discovery = disable" in airscan
    assert "ws-discovery = off" in airscan
    for unit in (
        "avahi-daemon.service",
        "avahi-daemon.socket",
        "cups-browsed.service",
        "saned.socket",
    ):
        mask = ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / unit
        assert mask.is_symlink()
        assert mask.readlink().as_posix() == "/dev/null"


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
    rbo_data_doc = (ROOT / "os-build" / "RBO_DATA.md").read_text(encoding="utf-8")
    assert "ext4" in rbo_data_doc
    assert "state.json" in rbo_data_doc
    assert "wear-leveling" in rbo_data_doc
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
    assert "ML-DSA-87" in wrapper
    assert "ML-DSA-65" in wrapper
    assert "SIG_ml_dsa_87" in pin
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


def test_audio_and_unneeded_hardware_stripped():
    listed = {
        line.strip()
        for line in (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    for forbidden in (
        "alsa-utils",
        "alsa-base",
        "pulseaudio",
        "pipewire",
        "wireplumber",
        "jackd",
        "jackd2",
        "speech-dispatcher",
        "brltty",
        "cron",
        "anacron",
        "unattended-upgrades",
        "packagekit",
    ):
        assert forbidden not in listed

    hw_conf = (ROOT / "os-build" / "modprobe.d" / "no-unneeded-hardware.conf").read_text(encoding="utf-8")
    overlay_hw = (ROOT / "os-build" / "overlay" / "etc" / "modprobe.d" / "no-unneeded-hardware.conf").read_text(
        encoding="utf-8"
    )
    assert hw_conf == overlay_hw
    for token in (
        "install snd /bin/false",
        "install snd_hda_intel /bin/false",
        "install soundcore /bin/false",
        "install pcspkr /bin/false",
        "install snd_usb_audio /bin/false",
        "install uvcvideo /bin/false",
        "install firewire_core /bin/false",
        "install thunderbolt /bin/false",
        "install nfs /bin/false",
        "install cifs /bin/false",
    ):
        assert token in hw_conf
    assert "blacklist squashfs" not in hw_conf
    assert "blacklist ext4" not in hw_conf
    assert "blacklist usblp" not in hw_conf

    build_sh = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    assert "modprobe.blacklist=snd_hda_intel" in build_sh
    assert "kernel/sound" in build_sh
    assert "kernel/drivers/media" in build_sh
    assert "kernel/drivers/net" in build_sh
    assert "update-initramfs -u -k" in build_sh
    assert "--mute-audio" in build_sh


def test_kiosk_autologin_xset_unprivileged_browser_and_usb_path():
    build = (ROOT / "os-build" / "build-iso.sh").read_text(encoding="utf-8")
    # tty1 autologin drop-in must sort after live-config_autologin.conf.
    assert "getty@tty1.service.d/zz-autologin.conf" in build
    assert "getty@tty1.service.d/autologin.conf\" <<'EOF'" not in build
    assert "zz-autologin.conf" > "live-config_autologin.conf"
    assert "--autologin root" in build
    # xset must be restored after the compiler purge and required.
    assert "command -v xset" in build
    assert "restoring x11-xserver-utils" in build
    # Chromium runs as the unprivileged kiosk user with its sandbox enabled.
    assert "useradd --system --user-group --create-home" in build
    assert "runuser -u kiosk" in build
    assert "--no-sandbox" not in build

    path_unit = (
        ROOT / "os-build" / "overlay" / "etc" / "systemd" / "system" / "rbo-usb-peripherals.path"
    ).read_text(encoding="utf-8")
    directives = [
        line.strip()
        for line in path_unit.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "PathChanged=/var/ipp-usb/dev" in directives
    assert not any(d.startswith("PathExists=") for d in directives)
    assert not any(d.startswith("PathExistsGlob=") for d in directives)
    assert not any(d.startswith("MakeDirectory=") for d in directives)
    assert "systemctl enable rbo-usb-peripherals.service" in build

    verify = (ROOT / "os-build" / "verify-image.sh").read_text(encoding="utf-8")
    assert "../../work/iso/live/filesystem.squashfs" in verify
    assert "does not match the filesystem.squashfs embedded" in verify
    assert "/usr/bin/xset" in verify
