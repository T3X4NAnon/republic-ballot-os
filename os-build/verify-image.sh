#!/usr/bin/env bash
# Verify Republic Ballot OS image hashes and the no-network packaging policy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT}/os-build"
OUT_DIR="${BUILD_DIR}/out"
PACKAGES="${BUILD_DIR}/packages.list"
BLACKLIST="${BUILD_DIR}/modprobe.d/no-network.conf"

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
  verify-image.sh --image os-build/out/republic-ballot-os-0.1.0-amd64.iso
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
  rm -rf "${tmp}"
  echo "squashfs inspection PASS"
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
