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
)

usage() {
  cat <<'EOF'
Usage:
  verify-image.sh --policy
  verify-image.sh --image os-build/out/republic-ballot-os-0.1.2-amd64.iso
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
    x11-xserver-utils unclutter; do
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
  if grep -RInE '<input|id="osk"|keyboard-toggle|On-screen keyboard' "${ROOT}/ui"; then
    echo "FORBIDDEN: kiosk UI must be tap-only with no text inputs or on-screen keyboard" >&2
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
  if ! grep -q 'batch_' "${ROOT}/tabulator/session.py" || ! grep -q 'write_fsync' "${ROOT}/tabulator/session.py"; then
    echo "MISSING: fsync-flushed signed batch checkpoints" >&2
    failed=1
  fi
  if ! grep -q 'ML-DSA-65 PUBLIC KEY SHA3-256 FINGERPRINT' "${ROOT}/tabulator/printer.py"; then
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
    echo "FORBIDDEN: ML-DSA-65 secret key must stay in RAM" >&2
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
  if ! grep -q 'ctypes' "${ROOT}/crypto/liboqs.py" || ! grep -q 'ML-DSA-65' "${ROOT}/crypto/liboqs.py"; then
    echo "MISSING: ctypes liboqs ML-DSA-65 wrapper" >&2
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
  for pkg in network-manager wpasupplicant openssh-server bluez; do
    if [[ -e "${tmp}/root/usr/sbin/${pkg}" || -e "${tmp}/root/usr/bin/${pkg}" ]]; then
      echo "forbidden binary present in image: ${pkg}" >&2
      rm -rf "${tmp}"
      exit 1
    fi
  done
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
    sibling="$(dirname "${image}")/../work/iso/live/filesystem.squashfs"
    if [[ -f "${sibling}" ]]; then
      inspect_squashfs "${sibling}"
    fi
    echo "image verification PASS"
    ;;
  *)
    usage
    exit 1
    ;;
esac
