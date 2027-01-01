#!/usr/bin/env bash
# Verify Republic Ballot OS image hashes and the no-network packaging policy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT}/os-build"
PACKAGES="${BUILD_DIR}/packages.list"
BLACKLIST="${BUILD_DIR}/modprobe.d/no-network.conf"
LIBOQS_PIN="${BUILD_DIR}/liboqs.pin"
CUPS_VERSION_FLOOR="2.4.2-3+deb12u10"
SNAPSHOT_FLOOR_STAMP="20261129T000000Z"

FORBIDDEN_PACKAGES=(
  network-manager
  wpasupplicant
  openssh-server
  openssh-client
  bluetooth
  bluez
  wireless-tools
  iw
  firmware-iwlwifi
  firmware-atheros
  firmware-realtek
  firmware-brcm80211
  modemmanager
  cups-browsed
  avahi-daemon
  avahi-utils
  libnss-mdns
  hplip
  wget
  hannah-foo2zjs
  alsa-utils
  alsa-base
  pulseaudio
  pipewire
  wireplumber
  jackd
  jackd2
  speech-dispatcher
  brltty
  cron
  anacron
  unattended-upgrades
  packagekit
)

usage() {
  cat <<'EOF'
Usage:
  verify-image.sh --policy
  verify-image.sh --image os-build/out/republic-ballot-os-0.1.3-amd64.iso
EOF
}

policy_check() {
  local failed=0
  echo "==> checking packages.list for forbidden network packages"
  for pkg in "${FORBIDDEN_PACKAGES[@]}"; do
    if grep -Eiq "^${pkg}$" "${PACKAGES}"; then
      echo "FORBIDDEN package listed: ${pkg}" >&2
      failed=1
    fi
  done

  echo "==> checking required offline packages"
  for pkg in sane-utils libsane1 cups ipp-usb live-boot python3 \
    xserver-xorg xserver-xorg-input-libinput xserver-xorg-input-evdev \
    x11-xserver-utils unclutter \
    sane-airscan libsane-hpaio cups-filters openprinting-ppds \
    foomatic-db-compressed-ppds printer-driver-gutenprint \
    printer-driver-hpcups printer-driver-postscript-hp \
    printer-driver-brlaser printer-driver-splix printer-driver-pxljr \
    printer-driver-foo2zjs printer-driver-escpr printer-driver-c2esp \
    printer-driver-m2300w printer-driver-min12xxw printer-driver-pnm2ppa \
    printer-driver-ptouch printer-driver-sag-gdi printer-driver-fujixerox \
    printer-driver-oki; do
    if ! grep -Eiq "^${pkg}$" "${PACKAGES}"; then
      echo "MISSING required package: ${pkg}" >&2
      failed=1
    fi
  done

  echo "==> checking kernel module blacklist"
  for token in iwlwifi bluetooth r8169 cfg80211; do
    if ! grep -q "${token}" "${BLACKLIST}"; then
      echo "MISSING blacklist entry: ${token}" >&2
      failed=1
    fi
  done

  echo "==> checking production runtime has no demo or synthetic ballot injection"
  if [[ -e "${ROOT}/tabulator/generate_ballot.py" ]]; then
    echo "FORBIDDEN: tabulator/generate_ballot.py must not exist in production code" >&2
    failed=1
  fi
  if [[ ! -f "${ROOT}/tests/generate_ballot.py" ]]; then
    echo "MISSING: tests/generate_ballot.py test helper" >&2
    failed=1
  fi
  if grep -RInE 'DemoScanner|generate_ballot|sample_deck|Demo scan|mode.: .demo' \
    "${ROOT}/ui" \
    "${ROOT}/tabulator/scanner.py" \
    "${ROOT}/tabulator/session.py"; then
    echo "FORBIDDEN: demo/simulated scanner or synthetic ballot injection in production runtime" >&2
    failed=1
  fi
  if ! grep -q 'tests/' "${BUILD_DIR}/build-iso.sh" || ! grep -q 'generate_ballot' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must explicitly exclude tests/ and ballot-generator helpers" >&2
    failed=1
  fi

  echo "==> checking touchscreen kiosk hardening"
  for token in \
    'xset s off' \
    'xset -dpms' \
    'xset s noblank' \
    '--touch-events=enabled' \
    '--disable-pinch' \
    '--overscroll-history-navigation=0' \
    '--noerrdialogs' \
    '--disable-infobars' \
    '--disable-session-crashed-bubble' \
    '--check-for-update-interval=31536000'
  do
    if ! grep -Fq -- "${token}" "${BUILD_DIR}/build-iso.sh"; then
      echo "MISSING touch-kiosk flag: ${token}" >&2
      failed=1
    fi
  done
  if ! grep -q 'touch-action: manipulation' "${ROOT}/ui/static/app.css"; then
    echo "MISSING touch-action: manipulation in kiosk CSS" >&2
    failed=1
  fi
  if ! grep -q 'user-select: none' "${ROOT}/ui/static/app.css"; then
    echo "MISSING user-select: none on kiosk controls" >&2
    failed=1
  fi
  if grep -RInE 'id="osk"|keyboard-toggle|On-screen keyboard' "${ROOT}/ui"; then
    echo "FORBIDDEN: kiosk UI must not use a general on-screen keyboard overlay" >&2
    failed=1
  fi
  if ! grep -q 'id="open-worker-1"' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'id="close-worker-1"' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'id="clock-confirm-btn"' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'opening-signoff-notice' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'closing-signoff-notice' "${ROOT}/ui/static/index.html"; then
    echo "MISSING: kiosk UI must require two poll-worker full names at opening clock confirmation and closing tally lock" >&2
    failed=1
  fi
  if grep -RInE 'worker_1_full_name|worker_2_full_name' "${ROOT}/ui/static/index.html" "${ROOT}/tabulator/printer.py"; then
    echo "FORBIDDEN: public kiosk pages and tapes must not print poll-worker full names" >&2
    failed=1
  fi

  echo "==> checking v0.1.1 security and power-loss policy"
  if grep -nE 'cp "\$\{BUILD_DIR\}/modprobe.d/no-network.conf"' "${BUILD_DIR}/build-iso.sh"; then
    echo "FORBIDDEN: build-iso.sh must not cp no-network.conf; minbase lacks /etc/modprobe.d" >&2
    failed=1
  fi
  # Match the literal installer line in build-iso.sh; do not expand the variables.
  # shellcheck disable=SC2016
  install_d_count="$(grep -cF 'install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf" "${CHROOT}/etc/modprobe.d/no-network.conf"' "${BUILD_DIR}/build-iso.sh" || true)"
  if [[ "${install_d_count}" -lt 2 ]]; then
    echo "MISSING: build-iso.sh must install -D -m 0644 no-network.conf twice" >&2
    failed=1
  fi
  if grep -nE 'host=.0\.0\.0\.0.|0\.0\.0\.0' "${ROOT}/ui/app.py" "${BUILD_DIR}/build-iso.sh"; then
    echo "FORBIDDEN: kiosk must never bind 0.0.0.0" >&2
    failed=1
  fi
  if ! grep -q 'host="127.0.0.1"' "${ROOT}/ui/app.py"; then
    echo "MISSING: uvicorn must bind 127.0.0.1" >&2
    failed=1
  fi
  if ! grep -q 'ALLOWED_HOST_HEADERS' "${ROOT}/ui/app.py" || ! grep -q '127.0.0.1:8080' "${ROOT}/ui/app.py" || ! grep -q 'localhost:8080' "${ROOT}/ui/app.py"; then
    echo "MISSING: strict Host header validation for 127.0.0.1:8080 and localhost:8080" >&2
    failed=1
  fi
  if grep -n 'CORSMiddleware' "${ROOT}/ui/app.py"; then
    echo "FORBIDDEN: CORS must stay disabled" >&2
    failed=1
  fi
  if ! grep -q 'secrets.token_urlsafe(32)' "${ROOT}/ui/app.py"; then
    echo "MISSING: per-boot kiosk bearer token" >&2
    failed=1
  fi
  if ! grep -q 'secrets.SystemRandom().shuffle' "${ROOT}/crypto/cvr.py"; then
    echo "MISSING: cryptographic CVR shuffle" >&2
    failed=1
  fi
  if ! grep -q 'RBO_DATA_DIR' "${ROOT}/tabulator/data_dir.py" || ! grep -q 'RBO_DATA' "${BUILD_DIR}/overlay/usr/local/sbin/mount-rbo-data.sh"; then
    echo "MISSING: RBO_DATA Election Day data directory support" >&2
    failed=1
  fi
  if ! grep -q 'state.json' "${ROOT}/tabulator/session.py" || ! grep -q 'write_fsync' "${ROOT}/tabulator/session.py"; then
    echo "MISSING: fsync-flushed per-ballot signed state.json snapshots" >&2
    failed=1
  fi
  if grep -nE 'state_a\.json|state_b\.json' "${ROOT}/tabulator/session.py"; then
    echo "FORBIDDEN: A/B alternating state files; use a single atomic state.json" >&2
    failed=1
  fi
  if ! grep -q 'republic-ballot-os-running-state' "${ROOT}/crypto/verify_bundle.py"; then
    echo "MISSING: running-state format identifier for per-ballot snapshots" >&2
    failed=1
  fi
  if ! grep -q 'ML-DSA-87 PUBLIC KEY SHA3-256 FINGERPRINT' "${ROOT}/tabulator/printer.py"; then
    echo "MISSING: prominent public-key fingerprint on audit tapes" >&2
    failed=1
  fi
  if ! grep -q 'fingerprint-pill' "${ROOT}/ui/static/index.html"; then
    echo "MISSING: public-key fingerprint in the kiosk status strip" >&2
    failed=1
  fi
  if [[ ! -f "${BUILD_DIR}/overlay/etc/udev/rules.d/99-rbo-data.rules" || ! -f "${BUILD_DIR}/overlay/etc/systemd/system/rbo-data-mount.service" ]]; then
    echo "MISSING: RBO_DATA udev/systemd integration" >&2
    failed=1
  fi
  if grep -RInE 'secret_key|SECRET_KEY' "${ROOT}/tabulator/session.py" | grep -E 'write|dump|export' >/dev/null; then
    echo "FORBIDDEN: ML-DSA-87 secret key must stay in RAM" >&2
    failed=1
  fi

  echo "==> checking v0.1.2 constant-time liboqs signer and ISO boot policy"
  if grep -RInE 'dilithium-py|dilithium_py' \
    "${ROOT}/requirements.txt" \
    "${ROOT}/pyproject.toml" \
    "${ROOT}/crypto" \
    "${ROOT}/tabulator" \
    "${ROOT}/ui"; then
    echo "FORBIDDEN: pure-Python dilithium-py must not remain in the runtime" >&2
    failed=1
  fi
  if [[ ! -f "${ROOT}/crypto/liboqs.py" ]]; then
    echo "MISSING: crypto/liboqs.py ctypes wrapper" >&2
    failed=1
  fi
  if ! grep -q 'ctypes' "${ROOT}/crypto/liboqs.py" || ! grep -q 'ML-DSA-87' "${ROOT}/crypto/liboqs.py"; then
    echo "MISSING: ctypes liboqs ML-DSA-87 wrapper" >&2
    failed=1
  fi
  if ! grep -q 'from crypto import liboqs' "${ROOT}/crypto/pq_sign.py"; then
    echo "MISSING: pq_sign.py must use the liboqs wrapper" >&2
    failed=1
  fi
  if [[ ! -f "${LIBOQS_PIN}" ]] || ! grep -q 'LIBOQS_SHA256=' "${LIBOQS_PIN}" || ! grep -q 'LIBOQS_VERSION=0.17.0' "${LIBOQS_PIN}"; then
    echo "MISSING: pinned liboqs release and SHA-256" >&2
    failed=1
  fi
  if ! grep -q 'build-liboqs.sh' "${BUILD_DIR}/build-iso.sh" || ! grep -q 'liboqs.so' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must build and install the liboqs runtime" >&2
    failed=1
  fi
  if ! grep -q 'must not contain compilers' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must keep compilers out of the live image" >&2
    failed=1
  fi
  if grep -Eiq '^(gcc|g\+\+|cmake|make|build-essential)$' "${PACKAGES}"; then
    echo "FORBIDDEN: compiler packages must not be listed for the live image" >&2
    failed=1
  fi
  if ! grep -q 'env -u SOURCE_DATE_EPOCH mksquashfs' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: mksquashfs must unset SOURCE_DATE_EPOCH when passing explicit timestamps" >&2
    failed=1
  fi
  if ! grep -q 'grub-mkrescue' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must assemble a hybrid BIOS+UEFI ISO with grub-mkrescue" >&2
    failed=1
  fi
  if grep -q 'eltorito.img' "${BUILD_DIR}/build-iso.sh" || grep -q 'Fallback ISO' "${BUILD_DIR}/build-iso.sh"; then
    echo "FORBIDDEN: build-iso.sh must not fall back to a non-bootable data ISO" >&2
    failed=1
  fi
  if ! grep -q 'BIOS El Torito' "${BUILD_DIR}/build-iso.sh" || ! grep -q 'UEFI El Torito' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must fail unless BIOS and UEFI El Torito images are present" >&2
    failed=1
  fi

  echo "==> checking Bookworm snapshot pin and CUPS LTS floor"
  if grep -q '20250601T000000Z' "${BUILD_DIR}/build-iso.sh" "${ROOT}/README.md"; then
    echo "FORBIDDEN: Bookworm snapshot pin is still 20250601T000000Z" >&2
    failed=1
  fi
  if ! grep -q 'debian-security' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must install packages from debian-security; Bookworm LTS CUPS updates are not in the main debian archive" >&2
    failed=1
  fi
  if ! grep -q "${CUPS_VERSION_FLOOR}" "${BUILD_DIR}/build-iso.sh" || ! grep -q "${CUPS_VERSION_FLOOR}" "${BUILD_DIR}/verify-image.sh"; then
    echo "MISSING: cups version floor ${CUPS_VERSION_FLOOR} (DLA-4952-1)" >&2
    failed=1
  fi
  snapshot_stamp="$(grep -E '^SNAPSHOT_STAMP=' "${BUILD_DIR}/build-iso.sh" | head -n1 | sed -E 's/.*:-([0-9]{8}T[0-9]{6}Z).*/\1/')"
  security_stamp="$(grep -E '^SECURITY_SNAPSHOT_STAMP=' "${BUILD_DIR}/build-iso.sh" | head -n1 | sed -E 's/.*:-([0-9]{8}T[0-9]{6}Z).*/\1/')"
  if [[ -z "${snapshot_stamp}" || "${snapshot_stamp}" < "${SNAPSHOT_FLOOR_STAMP}" ]]; then
    echo "MISSING: debian snapshot stamp must be on or after 2026-11-29 (DLA-4952-1); got '${snapshot_stamp}'" >&2
    failed=1
  fi
  if [[ -z "${security_stamp}" || "${security_stamp}" < "${SNAPSHOT_FLOOR_STAMP}" ]]; then
    echo "MISSING: debian-security snapshot stamp must be on or after 2026-11-29 (DLA-4952-1); got '${security_stamp}'" >&2
    failed=1
  fi
  if grep -E '^[^#]*RUN\+=' "${BUILD_DIR}/overlay/etc/udev/rules.d/99-rbo-data.rules"; then
    echo "FORBIDDEN: udev must not run the RBO_DATA mount helper from a RUN rule" >&2
    failed=1
  fi
  if ! grep -q 'SYSTEMD_WANTS' "${BUILD_DIR}/overlay/etc/udev/rules.d/99-rbo-data.rules"; then
    echo "MISSING: udev must trigger rbo-data-mount.service via SYSTEMD_WANTS" >&2
    failed=1
  fi
  if ! grep -q 'nosuid,nodev,noexec' "${BUILD_DIR}/overlay/usr/local/sbin/mount-rbo-data.sh"; then
    echo "MISSING: RBO_DATA mount options nosuid,nodev,noexec" >&2
    failed=1
  fi

  echo "==> checking offline scanner and printer air-gap policy"
  if ! grep -q 'systemctl mask avahi-daemon.service' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must mask avahi-daemon.service" >&2
    failed=1
  fi
  if ! grep -q 'cups-browsed.service' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must mask or disable cups-browsed.service" >&2
    failed=1
  fi
  if ! grep -q 'apt-get purge -y cups-browsed' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must purge cups-browsed when it is not hard-required" >&2
    failed=1
  fi
  for unit in avahi-daemon.service avahi-daemon.socket cups-browsed.service \
    saned.socket saned.service; do
    target="${BUILD_DIR}/overlay/etc/systemd/system/${unit}"
    if [[ ! -L "${target}" || "$(readlink "${target}")" != "/dev/null" ]]; then
      echo "MISSING: overlay must mask ${unit} to /dev/null" >&2
      failed=1
    fi
  done
  if ! grep -q '^Listen 127.0.0.1:631$' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf" \
    || ! grep -q '^Listen /run/cups/cups.sock$' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf" \
    || ! grep -q '^Browsing Off$' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf"; then
    echo "MISSING: cupsd.conf must Listen 127.0.0.1:631 and /run/cups/cups.sock with Browsing Off" >&2
    failed=1
  fi
  if grep -E '^Listen ' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf" \
    | grep -Ev '^Listen (127\.0\.0\.1:631|/run/cups/cups\.sock)$'; then
    echo "FORBIDDEN: cupsd.conf must not listen on any address other than 127.0.0.1:631 and /run/cups/cups.sock" >&2
    failed=1
  fi
  if ! grep -q '^WebInterface No$' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf"; then
    echo "MISSING: cupsd.conf must set WebInterface No" >&2
    failed=1
  fi
  if ! grep -q '^FileDevice No$' "${BUILD_DIR}/overlay/etc/cups/cups-files.conf"; then
    echo "MISSING: cups-files.conf must set FileDevice No" >&2
    failed=1
  fi
  if ! grep -q '^ListenStream=$' "${BUILD_DIR}/overlay/etc/systemd/system/cups.socket.d/localhost.conf" \
    || ! grep -q '^ListenStream=127.0.0.1:631$' "${BUILD_DIR}/overlay/etc/systemd/system/cups.socket.d/localhost.conf" \
    || ! grep -q '^ListenStream=/run/cups/cups.sock$' "${BUILD_DIR}/overlay/etc/systemd/system/cups.socket.d/localhost.conf"; then
    echo "MISSING: cups.socket drop-in must reset ListenStream= and bind 127.0.0.1:631 plus the Unix socket" >&2
    failed=1
  fi
  if grep -Eq 'Port[[:space:]]+631|0\.0\.0\.0|Listen localhost' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf"; then
    echo "FORBIDDEN: cupsd.conf must not listen on a non-local address or the hostname localhost" >&2
    failed=1
  fi
  if ! grep -q 'dns-sd = disable' "${BUILD_DIR}/overlay/etc/ipp-usb/ipp-usb.conf" \
    || ! grep -q 'interface = loopback' "${BUILD_DIR}/overlay/etc/ipp-usb/ipp-usb.conf"; then
    echo "MISSING: ipp-usb.conf must disable DNS-SD and bind loopback" >&2
    failed=1
  fi
  if ! grep -q 'discovery = disable' "${BUILD_DIR}/overlay/etc/sane.d/airscan.conf" \
    || ! grep -q 'ws-discovery = off' "${BUILD_DIR}/overlay/etc/sane.d/airscan.conf"; then
    echo "MISSING: airscan.conf must disable DNS-SD and WS-Discovery" >&2
    failed=1
  fi
  if [[ ! -x "${BUILD_DIR}/overlay/usr/local/sbin/rbo-usb-peripherals.sh" ]]; then
    echo "MISSING: rbo-usb-peripherals.sh localhost USB helper" >&2
    failed=1
  fi
  if grep -RInE 'avahi-browse|cups-browsed|0\.0\.0\.0' \
    "${BUILD_DIR}/overlay/usr/local/sbin/rbo-usb-peripherals.sh"; then
    echo "FORBIDDEN: USB helper must not browse the network" >&2
    failed=1
  fi
  helper="${BUILD_DIR}/overlay/usr/local/sbin/rbo-usb-peripherals.sh"
  for token in \
    'flock -w 30' \
    '/run/rbo-usb-peripherals.lock' \
    'sanitize_airscan_name' \
    'valid_ipp_usb_port' \
    '60000' \
    '65535' \
    'chmod 0644' \
    'trap cleanup EXIT' \
    'valid_local_usb_uri' \
    'valid_local_ipp_uri' \
    'ipp_usb_queue_name' \
    'ipp://127.0.0.1:'; do
    if ! grep -Fq -- "${token}" "${helper}"; then
      echo "MISSING: USB helper hardening token: ${token}" >&2
      failed=1
    fi
  done
  if grep -q '070104' "${BUILD_DIR}/overlay/etc/udev/rules.d/99-rbo-usb-peripherals.rules"; then
    echo "FORBIDDEN: redundant IPP-USB udev match *:070104:* must be removed" >&2
    failed=1
  fi
  if ! grep -q 'timeout=SCAN_TIMEOUT' "${ROOT}/tabulator/scanner.py" \
    || ! grep -q -- '--device-name=' "${ROOT}/tabulator/scanner.py"; then
    echo "MISSING: scanner.py must use option-safe scanimage arguments and a timeout" >&2
    failed=1
  fi
  if ! grep -q 'timeout=PRINT_TIMEOUT' "${ROOT}/tabulator/printer.py" \
    || ! grep -q '"--"' "${ROOT}/tabulator/printer.py"; then
    echo "MISSING: printer.py must pass -- before the receipt path and use a timeout" >&2
    failed=1
  fi
  if [[ ! -f "${ROOT}/docs/HARDWARE.md" ]]; then
    echo "MISSING: docs/HARDWARE.md scanner and printer support notes" >&2
    failed=1
  fi
  if ! grep -q 'CVE-2026-34990' "${ROOT}/docs/HARDWARE.md" \
    || ! grep -q 'DLA-4952-1' "${ROOT}/docs/HARDWARE.md" \
    || ! grep -q 'do not close' "${ROOT}/docs/HARDWARE.md"; then
    echo "MISSING: HARDWARE.md must document that CVE-2026-34990 is not closed by DLA-4952-1" >&2
    failed=1
  fi
  if grep -Eiq 'DLA-4952-1.*(closes|fixes|resolved)|2\.4\.2-3\+deb12u10.*(closes|fixes|resolved)' "${ROOT}/docs/HARDWARE.md"; then
    echo "FORBIDDEN: HARDWARE.md must not claim DLA-4952-1 or deb12u10 closes CVE-2026-34990" >&2
    failed=1
  fi
  if grep -q '20250601T000000Z' "${ROOT}/docs/HARDWARE.md"; then
    echo "FORBIDDEN: HARDWARE.md must not hardcode the retired 20250601T000000Z snapshot" >&2
    failed=1
  fi
  if ! grep -q '20261219T143539Z' "${ROOT}/docs/HARDWARE.md" \
    || ! grep -q '20261219T173317Z' "${ROOT}/docs/HARDWARE.md" \
    || ! grep -q '2.4.2-3+deb12u11' "${ROOT}/docs/HARDWARE.md"; then
    echo "MISSING: HARDWARE.md must cite the verified 2026-12-19 snapshot pins and cups 2.4.2-3+deb12u11" >&2
    failed=1
  fi
  if ! grep -q 'AuthType Default' "${BUILD_DIR}/overlay/etc/cups/cupsd.conf"; then
    echo "MISSING: cupsd.conf must set AuthType Default on authenticated Limit blocks" >&2
    failed=1
  fi
  if ! grep -q '^SystemGroup root lpadmin$' "${BUILD_DIR}/overlay/etc/cups/cups-files.conf"; then
    echo "MISSING: cups-files.conf must set SystemGroup root lpadmin" >&2
    failed=1
  fi
  kiosk_unit="${BUILD_DIR}/overlay/etc/systemd/system/republic-ballot-kiosk.service"
  if ! grep -q '^User=root$' "${kiosk_unit}" || ! grep -q '^Group=root$' "${kiosk_unit}"; then
    echo "MISSING: kiosk service must run as root so CUPS @SYSTEM local printing works" >&2
    failed=1
  fi

  echo "==> checking v0.1.3 single-USB auto-provisioning, boot hash verification, SBOM, and SECURITY.md"
  for pkg in fdisk e2fsprogs; do
    if ! grep -Eiq "^${pkg}$" "${PACKAGES}"; then
      echo "MISSING required v0.1.3 package: ${pkg}" >&2
      failed=1
    fi
  done
  for req_file in \
    "${ROOT}/tabulator/rbo_provision.py" \
    "${ROOT}/tabulator/os_verify.py" \
    "${BUILD_DIR}/generate-sbom.py" \
    "${BUILD_DIR}/overlay/usr/local/sbin/verify-os-hash.sh" \
    "${BUILD_DIR}/overlay/etc/systemd/system/rbo-os-verify.service" \
    "${ROOT}/SECURITY.md"
  do
    if [[ ! -f "${req_file}" ]]; then
      echo "MISSING v0.1.3 file: ${req_file}" >&2
      failed=1
    fi
  done
  if ! grep -q 'Requires=rbo-os-verify.service' "${BUILD_DIR}/overlay/etc/systemd/system/republic-ballot-kiosk.service"; then
    echo "MISSING: republic-ballot-kiosk.service must require rbo-os-verify.service" >&2
    failed=1
  fi
  if ! grep -q 'OS SQUASHFS HASH VERIFICATION' "${ROOT}/tabulator/printer.py"; then
    echo "MISSING: Opening Zero Tape must print OS SquashFS verification hashes" >&2
    failed=1
  fi
  if ! grep -q 'info@republicballot.org' "${ROOT}/SECURITY.md"; then
    echo "MISSING: SECURITY.md must list info@republicballot.org disclosure contact" >&2
    failed=1
  fi

  echo "==> checking v0.1.3 security-audit hardening"
  mount_helper="${BUILD_DIR}/overlay/usr/local/sbin/mount-rbo-data.sh"
  if ! grep -q 'RBO_AUTO_PROVISION' "${mount_helper}" || ! grep -q -- '--no-provision' "${mount_helper}"; then
    echo "MISSING: mount-rbo-data.sh must honor RBO_AUTO_PROVISION and pass --no-provision" >&2
    failed=1
  fi
  if ! grep -q -- '--no-provision' "${ROOT}/tabulator/rbo_provision.py"; then
    echo "MISSING: rbo_provision.py must implement --no-provision" >&2
    failed=1
  fi
  if ! grep -q 'blkid is required to verify the RBO_DATA label and ext4 filesystem type' "${mount_helper}"; then
    echo "MISSING: mount-rbo-data.sh must fail closed when blkid is missing" >&2
    failed=1
  fi
  if grep -q '\[ -L "${REAL}" \]' "${mount_helper}"; then
    echo "FORBIDDEN: dead symlink check on resolved RBO_DATA path must be removed" >&2
    failed=1
  fi
  if ! grep -q 'blkid -o value -s TYPE' "${mount_helper}" || ! grep -q 'mount -t ext4' "${mount_helper}"; then
    echo "MISSING: mount-rbo-data.sh must verify FSTYPE=ext4 and mount with -t ext4" >&2
    failed=1
  fi
  if ! grep -q 'verify_pinned_boot_disk' "${ROOT}/tabulator/rbo_provision.py" \
    || ! grep -q 'SERIAL,WWN' "${ROOT}/tabulator/rbo_provision.py"; then
    echo "MISSING: rbo_provision.py must pin and re-verify boot-disk hardware identity" >&2
    failed=1
  fi
  if ! grep -q 'RBO_ALLOW_DEV_OVERRIDES' "${ROOT}/tabulator/os_verify.py" \
    || ! grep -q 'missing-status' "${ROOT}/tabulator/os_verify.py" \
    || ! grep -q 'NamedTemporaryFile' "${ROOT}/tabulator/os_verify.py"; then
    echo "MISSING: os_verify.py must gate status overrides, fail closed on live boots, and write status atomically" >&2
    failed=1
  fi
  if ! grep -q -- '--liboqs-so-sha256' "${BUILD_DIR}/generate-sbom.py" \
    || ! grep -q -- '--liboqs-so-sha256' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: SBOM generation must record the staged liboqs.so SHA-256" >&2
    failed=1
  fi
  if ! grep -q 'WARNING: OS VERIFICATION FAILED' "${ROOT}/tabulator/printer.py"; then
    echo "MISSING: Opening Zero Tape must print an explicit OS verification failure warning" >&2
    failed=1
  fi
  if grep -n 'deterministic=True' "${ROOT}/tabulator/session.py" "${ROOT}/crypto/pq_sign.py"; then
    echo "FORBIDDEN: dead deterministic=True signing argument must be removed" >&2
    failed=1
  fi
  if ! python3 - "${BUILD_DIR}/build-iso.sh" <<'PY'
import ast, pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = text.find('"${WORK_DIR}/iso/live/filesystem.squashfs"')
if start < 0:
    raise SystemExit("missing SquashFS hash-manifest Python heredoc")
marker = "<<'PY'\n"
idx = text.find(marker, start)
if idx < 0:
    raise SystemExit("missing SquashFS hash-manifest heredoc marker")
body = text[idx + len(marker):]
end = body.find("\nPY\n")
if end < 0:
    raise SystemExit("unterminated SquashFS hash-manifest heredoc")
ast.parse(body[:end])
print("squashfs hash-manifest heredoc parses")
PY
  then
    echo "MISSING: build-iso.sh SquashFS hash-manifest Python heredoc must parse" >&2
    failed=1
  fi

  echo "==> checking unauthorized USB insertion detection and poll-worker alert"
  usb_rules="${BUILD_DIR}/overlay/etc/udev/rules.d/99-rbo-usb-storage-watch.rules"
  usb_helper="${BUILD_DIR}/overlay/usr/local/sbin/rbo-usb-storage-watch.sh"
  usb_unit="${BUILD_DIR}/overlay/etc/systemd/system/rbo-usb-storage-watch@.service"
  usb_scan="${BUILD_DIR}/overlay/etc/systemd/system/rbo-usb-storage-scan.service"
  if [[ ! -f "${usb_rules}" || ! -x "${usb_helper}" || ! -f "${usb_unit}" || ! -f "${usb_scan}" ]]; then
    echo "MISSING: unauthorized USB storage watch udev/systemd integration" >&2
    failed=1
  fi
  if grep -E '^[^#]*RUN\+=' "${usb_rules}"; then
    echo "FORBIDDEN: udev must not run the USB storage watch helper from a RUN rule" >&2
    failed=1
  fi
  if ! grep -q 'SYSTEMD_WANTS' "${usb_rules}" || ! grep -q 'rbo-usb-storage-watch@' "${usb_rules}"; then
    echo "MISSING: udev must trigger rbo-usb-storage-watch@.service via SYSTEMD_WANTS" >&2
    failed=1
  fi
  if ! grep -q 'ENV{ID_BUS}=="usb"' "${usb_rules}"; then
    echo "MISSING: USB storage watch must match USB block devices only" >&2
    failed=1
  fi
  if [[ ! -f "${ROOT}/tabulator/usb_guard.py" ]]; then
    echo "MISSING: tabulator/usb_guard.py" >&2
    failed=1
  fi
  if ! grep -q 'unauthorized_usb_blocked' "${ROOT}/crypto/verify_bundle.py" \
    || ! grep -q 'unauthorized_usb_alert_dismissed' "${ROOT}/crypto/verify_bundle.py"; then
    echo "MISSING: verifier must allow USB insertion and dismissal audit events" >&2
    failed=1
  fi
  if ! grep -q 'id="usb-alert"' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'Unauthorized USB drive blocked' "${ROOT}/ui/static/index.html" \
    || ! grep -q 'Tell the presiding judge' "${ROOT}/ui/static/index.html" \
    || ! grep -q '/api/usb-alert/ack' "${ROOT}/ui/static/app.js"; then
    echo "MISSING: kiosk UI must show a plain-English unauthorized USB alert with acknowledgment" >&2
    failed=1
  fi
  if ! grep -q 'RBO_USB_GUARD=1' "${BUILD_DIR}/overlay/etc/systemd/system/republic-ballot-kiosk.service"; then
    echo "MISSING: kiosk service must enable the USB storage watcher" >&2
    failed=1
  fi
  if ! grep -q 'rbo-usb-storage-scan.service' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: build-iso.sh must enable rbo-usb-storage-scan.service" >&2
    failed=1
  fi
  if [[ ! -f "${ROOT}/docs/USB_STORAGE.md" ]]; then
    echo "MISSING: docs/USB_STORAGE.md operator notes for unauthorized USB detection" >&2
    failed=1
  fi
  if grep -RInE 'RepOS' "${ROOT}/ui" "${ROOT}/docs" "${ROOT}/README.md" "${ROOT}/SECURITY.md" "${ROOT}/tabulator/usb_guard.py"; then
    echo "FORBIDDEN: public text must say Republic Ballot OS, never a shorthand product name" >&2
    failed=1
  fi

  echo "==> checking audio and unneeded hardware stripping policy"
  HW_BLACKLIST="${BUILD_DIR}/modprobe.d/no-unneeded-hardware.conf"
  if [[ ! -f "${HW_BLACKLIST}" ]]; then
    echo "MISSING: ${HW_BLACKLIST}" >&2
    failed=1
  else
    for token in snd_hda_intel "install snd /bin/false" soundcore pcspkr snd_usb_audio uvcvideo videodev firewire_core thunderbolt; do
      if ! grep -q "${token}" "${HW_BLACKLIST}"; then
        echo "MISSING hardware blacklist entry: ${token}" >&2
        failed=1
      fi
    done
  fi
  if ! grep -q 'modprobe.blacklist=snd_hda_intel' "${BUILD_DIR}/build-iso.sh"; then
    echo "MISSING: GRUB kernel command line must blacklist snd_hda_intel and audio modules" >&2
    failed=1
  fi
  for pruned in 'kernel/sound' 'kernel/drivers/media' 'kernel/drivers/net' 'kernel/drivers/bluetooth' 'kernel/drivers/firewire' 'kernel/drivers/thunderbolt' 'update-initramfs'; do
    if ! grep -q "${pruned}" "${BUILD_DIR}/build-iso.sh"; then
      echo "MISSING: build-iso.sh must prune/rebuild ${pruned}" >&2
      failed=1
    fi
  done
  for masked_unit in 'sound.target' 'apt-daily.timer' 'apt-daily-upgrade.timer'; do
    if ! grep -q "${masked_unit}" "${BUILD_DIR}/build-iso.sh"; then
      echo "MISSING: build-iso.sh must mask ${masked_unit}" >&2
      failed=1
    fi
  done

  if [[ "${failed}" -ne 0 ]]; then
    echo "policy check FAILED" >&2
    exit 1
  fi
  echo "policy check PASS"
}

verify_hashes() {
  local image="$1"
  local dir
  dir="$(cd "$(dirname "${image}")" && pwd)"
  local base
  base="$(basename "${image}")"

  if [[ ! -f "${dir}/SHA256SUMS" || ! -f "${dir}/SHA3-256SUMS" ]]; then
    echo "missing SHA256SUMS or SHA3-256SUMS next to ${image}" >&2
    exit 1
  fi

  echo "==> verifying SHA256SUMS"
  (cd "${dir}" && sha256sum -c SHA256SUMS)

  echo "==> verifying SHA3-256SUMS"
  python3 - "${dir}" "${base}" <<'PY'
import hashlib, pathlib, sys
directory = pathlib.Path(sys.argv[1])
name = sys.argv[2]
expected = directory.joinpath("SHA3-256SUMS").read_text(encoding="ascii").split()[0]
actual = hashlib.sha3_256(directory.joinpath(name).read_bytes()).hexdigest()
if actual != expected:
    raise SystemExit(f"SHA3-256 mismatch: expected {expected}, got {actual}")
print(f"{actual}  {name}")
PY
}

inspect_squashfs() {
  local squashfs="$1"
  command -v unsquashfs >/dev/null 2>&1 || {
    echo "unsquashfs not installed; skip rootfs inspection"
    return 0
  }
  local tmp
  tmp="$(mktemp -d)"
  unsquashfs -d "${tmp}/root" "${squashfs}" >/dev/null
  for pkg in network-manager wpasupplicant openssh-server bluez cups-browsed; do
    if [[ -e "${tmp}/root/usr/sbin/${pkg}" || -e "${tmp}/root/usr/bin/${pkg}" ]]; then
      echo "forbidden binary present in image: ${pkg}" >&2
      rm -rf "${tmp}"
      exit 1
    fi
  done
  if [[ -e "${tmp}/root/usr/sbin/avahi-daemon" ]]; then
    if [[ ! -L "${tmp}/root/etc/systemd/system/avahi-daemon.service" ]] \
      || [[ "$(readlink "${tmp}/root/etc/systemd/system/avahi-daemon.service")" != "/dev/null" ]]; then
      echo "avahi-daemon is present and not masked" >&2
      rm -rf "${tmp}"
      exit 1
    fi
  fi
  if [[ -f "${tmp}/root/etc/cups/cupsd.conf" ]]; then
    if ! grep -q '^Listen 127.0.0.1:631$' "${tmp}/root/etc/cups/cupsd.conf" \
      || ! grep -q '^Listen /run/cups/cups.sock$' "${tmp}/root/etc/cups/cupsd.conf" \
      || ! grep -q '^Browsing Off$' "${tmp}/root/etc/cups/cupsd.conf"; then
      echo "image CUPS is not locked to 127.0.0.1:631 and /run/cups/cups.sock with browsing disabled" >&2
      rm -rf "${tmp}"
      exit 1
    fi
  fi
  if [[ ! -f "${tmp}/root/etc/modprobe.d/no-network.conf" ]]; then
    echo "image is missing /etc/modprobe.d/no-network.conf" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if [[ ! -e "${tmp}/root/usr/local/lib/liboqs.so" && ! -e "${tmp}/root/usr/lib/liboqs.so" ]]; then
    echo "image is missing the liboqs runtime shared library" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if [[ -e "${tmp}/root/usr/bin/gcc" || -e "${tmp}/root/usr/bin/cc" || -e "${tmp}/root/usr/bin/cmake" ]]; then
    echo "image contains compilers or cmake" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  app="${tmp}/root/opt/republic-ballot-os"
  for forbidden in tests tools tabulator/generate_ballot.py demo/sample_deck.json; do
    if [[ -e "${app}/${forbidden}" ]]; then
      echo "live image contains forbidden path: ${forbidden}" >&2
      rm -rf "${tmp}"
      exit 1
    fi
  done
  if grep -RInE 'DemoScanner|generate_ballot|sample_deck|Demo scan' \
    "${app}/ui" "${app}/tabulator/scanner.py" "${app}/tabulator/session.py"; then
    echo "live image contains simulated scanner or synthetic ballot injection code" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if grep -RInE 'dilithium_py|dilithium-py' "${app}"; then
    echo "live image contains the pure-Python dilithium-py signer" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  dpkg_status="${tmp}/root/var/lib/dpkg/status"
  if [[ -f "${dpkg_status}" ]] && grep -q '^Package: cups$' "${dpkg_status}"; then
    cups_version="$(python3 - "${dpkg_status}" <<'PY'
import pathlib, sys
status = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
package = None
version = None
for line in status.splitlines():
    if line.startswith("Package: "):
        package = line.split(": ", 1)[1]
        version = None
    elif line.startswith("Version: ") and package == "cups":
        version = line.split(": ", 1)[1]
        break
if not version:
    raise SystemExit("cups is installed but Version is missing from dpkg status")
print(version)
PY
)"
    if ! dpkg --compare-versions "${cups_version}" ge "${CUPS_VERSION_FLOOR}"; then
      echo "live image cups ${cups_version} is older than ${CUPS_VERSION_FLOOR}" >&2
      rm -rf "${tmp}"
      exit 1
    fi
    echo "installed cups ${cups_version} (>= ${CUPS_VERSION_FLOOR})"
  fi
  if [[ ! -f "${tmp}/root/etc/modprobe.d/no-unneeded-hardware.conf" ]]; then
    echo "image is missing /etc/modprobe.d/no-unneeded-hardware.conf" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if find "${tmp}/root/lib/modules" -path '*/kernel/sound*' -o -name 'snd_hda_intel.ko*' 2>/dev/null | grep -q .; then
    echo "image still contains kernel/sound or snd_hda_intel audio modules" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if ! find "${tmp}/root/lib/modules" -name 'usblp.ko*' 2>/dev/null | grep -q .; then
    echo "image is missing USB printer kernel driver usblp.ko" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if [[ ! -x "${tmp}/root/usr/bin/xset" ]]; then
    echo "image is missing xset (x11-xserver-utils); the kiosk X session would exit" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if [[ ! -f "${tmp}/root/etc/systemd/system/getty@tty1.service.d/zz-autologin.conf" ]] \
    || [[ -e "${tmp}/root/etc/systemd/system/getty@tty1.service.d/autologin.conf" ]]; then
    echo "image must ship getty@tty1 zz-autologin.conf (and no autologin.conf) so root autologin wins over live-config" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if ! grep -q '^kiosk:' "${tmp}/root/etc/passwd"; then
    echo "image is missing the unprivileged kiosk user" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if ! grep -q 'runuser -u kiosk' "${tmp}/root/root/.xinitrc" || grep -q -- '--no-sandbox' "${tmp}/root/root/.xinitrc"; then
    echo "image kiosk session must run Chromium as the kiosk user with its sandbox enabled" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if ! grep -q 'xauth extract /tmp/rbo-kiosk-xauth/Xauthority' "${tmp}/root/root/.xinitrc" || grep -q 'xauth nextract' "${tmp}/root/root/.xinitrc"; then
    echo "image kiosk session must copy the X cookie with xauth extract (binary); nextract writes text that X clients reject" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if ! grep -q 'chown -R kiosk:kiosk /var/lib/rbo-kiosk' "${tmp}/root/root/.xinitrc"; then
    echo "image kiosk session must chown /var/lib/rbo-kiosk to kiosk (SquashFS is built -all-root)" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if grep -qE '^(PathExists|MakeDirectory)=' "${tmp}/root/etc/systemd/system/rbo-usb-peripherals.path"; then
    echo "rbo-usb-peripherals.path must not level-trigger on the directory it watches" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  if [[ ! -x "${tmp}/root/usr/sbin/cupsd" ]] || [[ ! -x "${tmp}/root/usr/bin/scanimage" ]]; then
    echo "image is missing cupsd or scanimage (printer/scanner runtime)" >&2
    rm -rf "${tmp}"
    exit 1
  fi
  rm -rf "${tmp}"
  echo "squashfs inspection PASS"
}

inspect_iso_boot() {
  local image="$1"
  command -v xorriso >/dev/null 2>&1 || {
    echo "xorriso not installed; skip ISO boot inspection"
    return 0
  }
  local el_torito system_area
  el_torito="$(xorriso -indev "${image}" -report_el_torito plain 2>/dev/null || true)"
  system_area="$(xorriso -indev "${image}" -report_system_area plain 2>/dev/null || true)"
  if ! grep -Eqi 'BIOS' <<<"${el_torito}"; then
    echo "ISO is missing a BIOS El Torito boot image" >&2
    exit 1
  fi
  if ! grep -Eqi 'UEFI|EFI' <<<"${el_torito}"; then
    echo "ISO is missing a UEFI El Torito boot image" >&2
    exit 1
  fi
  if ! grep -Eqi 'MBR|GRUB' <<<"${system_area}"; then
    echo "ISO is missing a hybrid GRUB MBR" >&2
    exit 1
  fi
  if ! grep -Eqi 'GPT|EFI' <<<"${system_area}"; then
    echo "ISO is missing a GPT EFI System partition" >&2
    exit 1
  fi
  echo "ISO boot inspection PASS"
}

case "${1:-}" in
  --policy)
    policy_check
    ;;
  --image)
    image="${2:-}"
    [[ -n "${image}" && -f "${image}" ]] || { usage; exit 1; }
    policy_check
    verify_hashes "${image}"
    inspect_iso_boot "${image}"
    image_dir="$(cd "$(dirname "${image}")" && pwd)"
    sibling=""
    for candidate in \
      "${image_dir}/live/filesystem.squashfs" \
      "${image_dir}/../work/iso/live/filesystem.squashfs" \
      "${image_dir}/../../work/iso/live/filesystem.squashfs" \
      "${BUILD_DIR}/work/iso/live/filesystem.squashfs"; do
      if [[ -f "${candidate}" ]]; then
        sibling="${candidate}"
        break
      fi
    done
    if [[ -z "${sibling}" ]]; then
      echo "cannot locate filesystem.squashfs for ${image}; SquashFS inspection did not run" >&2
      exit 1
    fi
    # The inspected SquashFS must be the one embedded in this ISO.
    if command -v xorriso >/dev/null 2>&1; then
      embedded_tmp="$(mktemp -d)"
      xorriso -osirrox on -indev "${image}" -extract /live/filesystem.squashfs "${embedded_tmp}/filesystem.squashfs" >/dev/null 2>&1
      if [[ ! -f "${embedded_tmp}/filesystem.squashfs" ]] \
        || ! cmp -s "${embedded_tmp}/filesystem.squashfs" "${sibling}"; then
        echo "SquashFS ${sibling} does not match the filesystem.squashfs embedded in ${image}" >&2
        rm -rf "${embedded_tmp}"
        exit 1
      fi
      rm -rf "${embedded_tmp}"
    fi
    inspect_squashfs "${sibling}"
    echo "image verification PASS"
    ;;
  *)
    usage
    exit 1
    ;;
esac
