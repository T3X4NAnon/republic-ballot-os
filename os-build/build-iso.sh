#!/usr/bin/env bash
# Reproducible Debian minbase SquashFS live-ISO builder for Republic Ballot OS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT}/os-build"
OUT_DIR="${OUT_DIR:-${BUILD_DIR}/out}"
WORK_DIR="${BUILD_DIR}/work"
CHROOT="${WORK_DIR}/chroot"
PACKAGES="${BUILD_DIR}/packages.list"
ARCH="${ARCH:-amd64}"
SUITE="${SUITE:-bookworm}"
# Verified snapshot.debian.org timestamps from 2026-12-19. Bookworm LTS CUPS
# updates live in debian-security, not the main debian archive: the 2026-12-19
# debian snapshot still ships cups 2.4.2-3+deb12u9, while debian-security
# 20261219T173317Z ships cups 2.4.2-3+deb12u11 (>= DLA-4952-1 2.4.2-3+deb12u10).
SNAPSHOT_STAMP="${SNAPSHOT_STAMP:-20261219T143539Z}"
SECURITY_SNAPSHOT_STAMP="${SECURITY_SNAPSHOT_STAMP:-20261219T173317Z}"
MIRROR="${MIRROR:-https://snapshot.debian.org/archive/debian/${SNAPSHOT_STAMP}/}"
SECURITY_MIRROR="${SECURITY_MIRROR:-https://snapshot.debian.org/archive/debian-security/${SECURITY_SNAPSHOT_STAMP}/}"
CUPS_VERSION_FLOOR="2.4.2-3+deb12u10"
VERSION="${VERSION:-0.1.6}"
IMAGE_NAME="${IMAGE_NAME:-republic-ballot-os-${VERSION}-${ARCH}}"
VOLID="${VOLID:-RBO_0_1_6}"

# Fixed timestamp so two builds of the same tree produce comparable artifacts.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"
export LC_ALL=C
umask 022

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required tool: $1" >&2
    exit 1
  }
}

if [[ "${EUID}" -ne 0 ]]; then
  echo "build-iso.sh must run as root (debootstrap and mount require it)" >&2
  exit 1
fi

need debootstrap
need mksquashfs
need xorriso
need grub-mkrescue
need sha256sum
need python3
need cmake
need make

rm -rf "${WORK_DIR}"
mkdir -p "${CHROOT}" "${OUT_DIR}" "${WORK_DIR}/iso/live" "${WORK_DIR}/iso/boot/grub"

echo "==> building pinned constant-time liboqs ML-DSA-87 (CNSA 2.0) + ML-DSA-65 runtime"
# Compile on the build host from a SHA-256-verified upstream tarball. Only the
# runtime shared library is copied into the chroot; compilers stay off the
# final SquashFS image.
bash "${BUILD_DIR}/build-liboqs.sh" --stage-runtime "${WORK_DIR}/liboqs-runtime"

echo "==> debootstrap ${SUITE} minbase from ${MIRROR}"
debootstrap --variant=minbase --arch="${ARCH}" "${SUITE}" "${CHROOT}" "${MIRROR}"

echo "==> installing pinned package list"
mapfile -t PKGS < <(grep -vE '^\s*(#|$)' "${PACKAGES}")
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf" "${CHROOT}/etc/modprobe.d/no-network.conf"
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-unneeded-hardware.conf" "${CHROOT}/etc/modprobe.d/no-unneeded-hardware.conf"
mount --bind /dev "${CHROOT}/dev"
mount --bind /proc "${CHROOT}/proc"
mount --bind /sys "${CHROOT}/sys"
cleanup() {
  umount -lf "${CHROOT}/dev" "${CHROOT}/proc" "${CHROOT}/sys" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# debootstrap only records the main debian snapshot. Bookworm LTS security
# updates, including cups >= ${CUPS_VERSION_FLOOR}, come from debian-security.
# Snapshot Release files are historical, so Valid-Until checks stay disabled.
install -D -m 0644 /dev/stdin "${CHROOT}/etc/apt/sources.list" <<EOF
deb [check-valid-until=no] ${MIRROR} ${SUITE} main
deb [check-valid-until=no] ${SECURITY_MIRROR} ${SUITE}-security main
EOF
install -D -m 0644 /dev/stdin "${CHROOT}/etc/apt/apt.conf.d/99-rbo-snapshot" <<'EOF'
Acquire::Check-Valid-Until "false";
EOF

chroot "${CHROOT}" apt-get update
chroot "${CHROOT}" apt-get install -y --no-install-recommends "${PKGS[@]}"

# dpkg-query format strings must stay single-quoted so the shell does not expand them.
# shellcheck disable=SC2016
if chroot "${CHROOT}" dpkg-query -W -f='${Status}\n' cups 2>/dev/null | grep -q 'install ok installed'; then
  # shellcheck disable=SC2016
  cups_version="$(chroot "${CHROOT}" dpkg-query -W -f='${Version}\n' cups)"
  if ! dpkg --compare-versions "${cups_version}" ge "${CUPS_VERSION_FLOOR}"; then
    echo "live image cups ${cups_version} is older than ${CUPS_VERSION_FLOOR}" >&2
    exit 1
  fi
  echo "installed cups ${cups_version} (>= ${CUPS_VERSION_FLOOR})"
fi

echo "==> installing liboqs runtime shared library into the chroot"
install -d "${CHROOT}/usr/local/lib"
cp -a "${WORK_DIR}/liboqs-runtime/liboqs.so"* "${CHROOT}/usr/local/lib/"
install -D -m 0644 /dev/stdin "${CHROOT}/etc/ld.so.conf.d/liboqs.conf" <<'EOF'
/usr/local/lib
EOF
chroot "${CHROOT}" ldconfig

echo "==> applying hardening overlay"
install -d "${CHROOT}/opt/republic-ballot-os/demo"
# Production runtime only. tests/, tools/, and ballot-generator helpers stay off the live image.
cp -a "${ROOT}/crypto" "${ROOT}/tabulator" "${ROOT}/ui" \
  "${ROOT}/requirements.txt" "${ROOT}/pyproject.toml" \
  "${CHROOT}/opt/republic-ballot-os/"
cp -a "${ROOT}/demo/sample_election.json" "${CHROOT}/opt/republic-ballot-os/demo/"
cp -a "${BUILD_DIR}/overlay/." "${CHROOT}/"
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf" "${CHROOT}/etc/modprobe.d/no-network.conf"
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-unneeded-hardware.conf" "${CHROOT}/etc/modprobe.d/no-unneeded-hardware.conf"

echo "==> confirming test and ballot-generator helpers are excluded"
for forbidden in \
  "${CHROOT}/opt/republic-ballot-os/tests" \
  "${CHROOT}/opt/republic-ballot-os/tools" \
  "${CHROOT}/opt/republic-ballot-os/tabulator/generate_ballot.py" \
  "${CHROOT}/opt/republic-ballot-os/demo/sample_deck.json"
do
  if [[ -e "${forbidden}" ]]; then
    echo "live image must not contain ${forbidden}" >&2
    exit 1
  fi
done
if grep -RInE 'DemoScanner|generate_ballot|sample_deck' \
  "${CHROOT}/opt/republic-ballot-os/ui" \
  "${CHROOT}/opt/republic-ballot-os/tabulator/scanner.py" \
  "${CHROOT}/opt/republic-ballot-os/tabulator/session.py"; then
  echo "live image contains simulated scanner or synthetic ballot injection code" >&2
  exit 1
fi
if grep -RInE 'dilithium_py|dilithium-py' "${CHROOT}/opt/republic-ballot-os"; then
  echo "live image must not contain the pure-Python dilithium-py signer" >&2
  exit 1
fi

# Drop residual network packages if a dependency pulled them in.
chroot "${CHROOT}" apt-get purge -y network-manager wpasupplicant openssh-server \
  openssh-client bluetooth bluez wireless-tools iw firmware-iwlwifi \
  firmware-atheros firmware-realtek firmware-brcm80211 >/dev/null 2>&1 || true
# cups-browsed is only a Recommends of cups-daemon. Purge it if anything pulled
# it in. avahi-daemon is a hard Depends of ipp-usb, so it stays installed and
# is masked below. wget is a Recommends of printer-driver-foo2zjs and a Depends
# of full hplip; neither belongs on the air-gapped live image.
chroot "${CHROOT}" apt-get purge -y cups-browsed avahi-utils libnss-mdns \
  avahi-autoipd wget >/dev/null 2>&1 || true
# Compilers and native build tools must not remain in the live image.
chroot "${CHROOT}" apt-get purge -y gcc g++ cpp make cmake binutils \
  build-essential >/dev/null 2>&1 || true
# Audio daemons/utilities and unneeded background packages do not belong on an
# air-gapped ballot tabulator.
chroot "${CHROOT}" apt-get purge -y alsa-utils alsa-base alsa-ucm-conf \
  alsa-topology-conf pulseaudio pulseaudio-utils pipewire pipewire-audio \
  pipewire-pulse pipewire-alsa wireplumber jackd jackd2 speech-dispatcher \
  espeak-ng brltty sound-theme-freedesktop modemmanager cron anacron \
  unattended-upgrades packagekit >/dev/null 2>&1 || true
chroot "${CHROOT}" apt-get autoremove -y >/dev/null 2>&1 || true
# Purging the "cpp" transitional package also removes x11-xserver-utils, which
# provides xset for the kiosk session. Put it back from the pinned snapshot and
# refuse to build an image whose kiosk session cannot run xset.
if ! chroot "${CHROOT}" sh -c 'command -v xset' >/dev/null 2>&1; then
  echo "==> restoring x11-xserver-utils (xset) removed by the compiler purge"
  chroot "${CHROOT}" apt-get install -y --no-install-recommends x11-xserver-utils >/dev/null
fi
if ! chroot "${CHROOT}" sh -c 'command -v xset' >/dev/null 2>&1; then
  echo "live image is missing xset (x11-xserver-utils); the kiosk session would exit" >&2
  exit 1
fi
chroot "${CHROOT}" apt-get clean

if chroot "${CHROOT}" sh -c 'command -v gcc || command -v cc || command -v cmake'; then
  echo "live image must not contain compilers or cmake" >&2
  exit 1
fi
if [[ ! -e "${CHROOT}/usr/local/lib/liboqs.so" ]]; then
  echo "live image is missing the liboqs runtime shared library" >&2
  exit 1
fi

# Disable network daemons and enable the local kiosk.
chroot "${CHROOT}" systemctl disable systemd-networkd.service systemd-networkd.socket \
  systemd-resolved.service networking.service >/dev/null 2>&1 || true
# Zero mDNS / printer-browsing / SANE network listeners. ipp-usb Depends on
# avahi-daemon, so the package remains installed and the units are masked.
chroot "${CHROOT}" systemctl mask avahi-daemon.service avahi-daemon.socket \
  cups-browsed.service saned.service saned.socket saned@.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl disable avahi-daemon.service avahi-daemon.socket \
  cups-browsed.service saned.service saned.socket >/dev/null 2>&1 || true
# Mask audio targets/services and background update/maintenance timers.
chroot "${CHROOT}" systemctl mask sound.target alsa-restore.service alsa-state.service \
  ModemManager.service wpa_supplicant.service NetworkManager.service bluetooth.service \
  packagekit.service unattended-upgrades.service cron.service anacron.service anacron.timer \
  systemd-timesyncd.service apt-daily.timer apt-daily.service apt-daily-upgrade.timer \
  apt-daily-upgrade.service dpkg-db-backup.timer dpkg-db-backup.service \
  e2scrub_all.timer e2scrub_all.service e2scrub_reap.service fstrim.timer fstrim.service \
  remote-fs.target >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl disable apt-daily.timer apt-daily-upgrade.timer \
  dpkg-db-backup.timer e2scrub_all.timer e2scrub_reap.service fstrim.timer \
  remote-fs.target >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable cups.service cups.socket >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-os-verify.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-data-mount.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-usb-peripherals.path >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-usb-storage-scan.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-usb-peripherals.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable republic-ballot-kiosk.service >/dev/null 2>&1 || true
chmod 755 "${CHROOT}/usr/local/sbin/verify-os-hash.sh" >/dev/null 2>&1 || true
chmod 755 "${CHROOT}/usr/local/sbin/mount-rbo-data.sh" >/dev/null 2>&1 || true
chmod 755 "${CHROOT}/usr/local/sbin/rbo-usb-peripherals.sh" >/dev/null 2>&1 || true
chmod 755 "${CHROOT}/usr/local/sbin/rbo-usb-storage-watch.sh" >/dev/null 2>&1 || true

if [[ -e "${CHROOT}/usr/sbin/cups-browsed" ]]; then
  echo "live image must not contain cups-browsed" >&2
  exit 1
fi
if [[ ! -L "${CHROOT}/etc/systemd/system/avahi-daemon.service" ]] \
  || [[ "$(readlink "${CHROOT}/etc/systemd/system/avahi-daemon.service")" != "/dev/null" ]]; then
  echo "live image must mask avahi-daemon.service" >&2
  exit 1
fi
if ! grep -q '^Listen 127.0.0.1:631$' "${CHROOT}/etc/cups/cupsd.conf" \
  || ! grep -q '^Listen /run/cups/cups.sock$' "${CHROOT}/etc/cups/cupsd.conf" \
  || ! grep -q '^Browsing Off$' "${CHROOT}/etc/cups/cupsd.conf"; then
  echo "CUPS must listen on 127.0.0.1:631 and /run/cups/cups.sock with browsing disabled" >&2
  exit 1
fi
if grep -Eq '^Listen ' "${CHROOT}/etc/cups/cupsd.conf" \
  && grep -E '^Listen ' "${CHROOT}/etc/cups/cupsd.conf" | grep -Ev '^Listen (127\.0\.0\.1:631|/run/cups/cups\.sock)$'; then
  echo "CUPS must not listen on any address other than 127.0.0.1:631 and /run/cups/cups.sock" >&2
  exit 1
fi
if ! grep -q '^FileDevice No$' "${CHROOT}/etc/cups/cups-files.conf"; then
  echo "CUPS must keep FileDevice No" >&2
  exit 1
fi
if ! grep -q 'dns-sd = disable' "${CHROOT}/etc/ipp-usb/ipp-usb.conf" \
  || ! grep -q 'interface = loopback' "${CHROOT}/etc/ipp-usb/ipp-usb.conf"; then
  echo "ipp-usb must stay on loopback with DNS-SD disabled" >&2
  exit 1
fi

# Install Python dependencies into an image-local virtualenv.
chroot "${CHROOT}" python3 -m venv /opt/republic-ballot-os/.venv
chroot "${CHROOT}" /opt/republic-ballot-os/.venv/bin/pip install --no-cache-dir \
  -r /opt/republic-ballot-os/requirements.txt

echo "==> confirming the chroot signer loads constant-time liboqs"
chroot "${CHROOT}" env PYTHONPATH=/opt/republic-ballot-os \
  /opt/republic-ballot-os/.venv/bin/python - <<'PY'
from crypto.pq_sign import generate_keypair, sign_bytes, verify_bytes
from crypto import liboqs

for alg in ("ML-DSA-87", "ML-DSA-65"):
    public_key, secret_key = generate_keypair(algorithm=alg)
    signature = sign_bytes(secret_key, b"republic-ballot-os-liboqs-smoke", algorithm=alg)
    if not verify_bytes(public_key, b"republic-ballot-os-liboqs-smoke", signature, algorithm=alg):
        raise SystemExit(f"liboqs {alg} smoke test failed")
print(f"liboqs runtime: {liboqs.library_path()}")
PY

# Read-only live root: overlayfs in RAM is provided by live-boot.
# Election Day data, when present, is mounted only from LABEL=RBO_DATA.
cat > "${CHROOT}/etc/fstab" <<'EOF'
# Live root is mounted read-only by live-boot; writes land in RAM overlay.
# Do not automount unlabeled USB storage. RBO_DATA is mounted by mount-rbo-data.sh.
EOF

# Autologin kiosk session.
# live-config's systemd generator writes
# /run/systemd/generator/getty@tty1.service.d/live-config_autologin.conf, which
# autologins the non-existent live user "user". systemd applies drop-ins in
# filename order across directories, so this drop-in is named zz-autologin.conf
# to sort after live-config_autologin.conf and keep the root autologin.
install -d "${CHROOT}/etc/systemd/system/getty@tty1.service.d"
rm -f "${CHROOT}/etc/systemd/system/getty@tty1.service.d/autologin.conf"
cat > "${CHROOT}/etc/systemd/system/getty@tty1.service.d/zz-autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --noclear %I $TERM
EOF

# Dedicated unprivileged account for the Chromium kiosk browser. Xorg keeps
# running from the root tty1 session; only the browser drops privileges so
# Chromium keeps its own sandbox enabled.
if ! chroot "${CHROOT}" getent passwd kiosk >/dev/null; then
  chroot "${CHROOT}" useradd --system --user-group --create-home \
    --home-dir /var/lib/rbo-kiosk --shell /usr/sbin/nologin \
    --comment "Republic Ballot OS kiosk browser" kiosk
fi
chroot "${CHROOT}" passwd -l kiosk >/dev/null
install -d -o root -g root -m 0755 "${CHROOT}/var/lib/rbo-kiosk"
chroot "${CHROOT}" chown kiosk:kiosk /var/lib/rbo-kiosk
cat > "${CHROOT}/root/.xinitrc" <<'EOF'
#!/bin/sh
# Touchscreen kiosk session: keep the panel awake and hide the pointer.
xset s off
xset -dpms
xset s noblank
unclutter -idle 0.5 -root &
openbox &
sleep 1
# The browser runs as the unprivileged kiosk user with Chromium's sandbox
# enabled. It gets its own copy of the X cookie (binary format, via xauth
# extract; nextract would write a text file X clients cannot use); root's
# cookie stays private.
# mksquashfs runs with -all-root, so the kiosk home directory is root-owned in
# the live image. Chromium aborts when HOME is not writable by its user, so hand
# the home directory to kiosk at session start.
chown -R kiosk:kiosk /var/lib/rbo-kiosk
chmod 0755 /var/lib/rbo-kiosk
install -d -o kiosk -g kiosk -m 0700 /tmp/rbo-kiosk
install -d -o kiosk -g kiosk -m 0700 /tmp/rbo-kiosk-xauth
XAUTHORITY="${XAUTHORITY:-/root/.Xauthority}" xauth extract /tmp/rbo-kiosk-xauth/Xauthority "$DISPLAY"
chown kiosk:kiosk /tmp/rbo-kiosk-xauth/Xauthority
chmod 0600 /tmp/rbo-kiosk-xauth/Xauthority
# The browser starts from the tty1 autologin while rbo-os-verify is still hashing
# the SquashFS, so the localhost kiosk app on 127.0.0.1:8080 is not listening yet.
# Chromium would show a connection-refused page and never retry, leaving a blank
# white screen. Show a local startup screen with a large countdown right away
# (a local file loads instantly, with no server race), then wait until
# GET http://127.0.0.1:8080/ actually returns HTTP 200 and the countdown has
# been visible for at least 5 seconds. Only then close the startup screen and
# open the precinct screen. No keypress is needed.
#
# The startup screen is drawn with xmessage instead of a second Chromium.
# On a cold boot the Chromium startup screen was still initializing when it
# was closed, and the precinct Chromium that followed then stayed on a blank
# white "Untitled" tab and never loaded 127.0.0.1:8080. xmessage starts
# instantly and never touches Chromium, so the precinct browser is the first
# and only Chromium started in the session.
START_SECONDS="$(cut -d' ' -f1 /proc/uptime)"
START_SECONDS="${START_SECONDS%%.*}"
xsetroot -solid '#001a4d' 2>/dev/null || true
SPLASH_PID=""
show_splash() {
  # $1 = countdown number (or empty)
  if [ -n "${SPLASH_PID}" ]; then
    kill "${SPLASH_PID}" 2>/dev/null
    wait "${SPLASH_PID}" 2>/dev/null
  fi
  printf 'REPUBLIC BALLOT OS\n\nStarting Republic Ballot OS\nPlease wait. The screen will open by itself.\n\n%s\n\nGetting the precinct screen ready...\n' "$1" | \
    xmessage -center -buttons '' \
      -bg '#001a4d' -fg '#ffd84d' \
      -fn '-urw-nimbus sans l-bold-r-normal--0-480-0-0-p-0-iso8859-1' \
      -file - >/dev/null 2>&1 &
  SPLASH_PID=$!
}
uptime_seconds() {
  cut -d' ' -f1 /proc/uptime | cut -d. -f1
}
show_splash 5

# Wait for the precinct server to answer HTTP 200 (up to 10 minutes).
# A failed check never counts as ready: if python3 cannot run, keep waiting
# and keep the startup screen up instead of launching the precinct screen early.
kiosk_http_ready() {
  python3 - <<'PYREADY'
import sys
import urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:8080/", timeout=3) as response:
        sys.exit(0 if response.status == 200 else 1)
except Exception:
    sys.exit(1)
PYREADY
}
READY=0
WAIT_DEADLINE=$(( $(date +%s) + 600 ))
while [ "$(date +%s)" -lt "${WAIT_DEADLINE}" ]; do
  if kiosk_http_ready; then
    READY=1
    break
  fi
  ELAPSED=$(( $(uptime_seconds) - START_SECONDS ))
  LEFT=$(( 5 - ELAPSED ))
  [ "${LEFT}" -lt 0 ] && LEFT=0
  show_splash "${LEFT}"
  sleep 1
done

# Keep the countdown on screen for at least 5 seconds.
while :; do
  ELAPSED=$(( $(uptime_seconds) - START_SECONDS ))
  [ "${ELAPSED:-0}" -ge 5 ] && break
  LEFT=$(( 5 - ELAPSED ))
  show_splash "${LEFT}"
  sleep 1
done

if [ "${READY}" -ne 1 ]; then
  # Never ready: leave the startup screen up rather than a blank error page.
  show_splash ""
  wait "${SPLASH_PID}"
  exit 0
fi

# Close the startup screen, then open the precinct screen.
if [ -n "${SPLASH_PID}" ]; then
  kill "${SPLASH_PID}" 2>/dev/null
  wait "${SPLASH_PID}" 2>/dev/null
fi
sleep 1

start_kiosk_browser() {
  runuser -u kiosk -- env HOME=/var/lib/rbo-kiosk USER=kiosk LOGNAME=kiosk \
    XAUTHORITY=/tmp/rbo-kiosk-xauth/Xauthority \
    chromium --kiosk --no-first-run --disable-translate --disable-sync \
    --touch-events=enabled --disable-pinch --overscroll-history-navigation=0 \
    --noerrdialogs --disable-infobars --disable-session-crashed-bubble \
    --check-for-update-interval=31536000 \
    --mute-audio \
    --user-data-dir=/tmp/rbo-kiosk http://127.0.0.1:8080 &
  KIOSK_PID=$!
}

# True once the precinct page has loaded: the browser window title then
# contains "Precinct Tabulator". A blank tab is titled "Untitled - Chromium".
kiosk_page_loaded() {
  for w in $(xprop -root _NET_CLIENT_LIST 2>/dev/null | sed 's/.*#//' | tr -d ','); do
    if xprop -id "${w}" _NET_WM_NAME WM_NAME 2>/dev/null | grep -q 'Precinct Tabulator'; then
      return 0
    fi
  done
  return 1
}

# Watchdog: if the precinct page has not loaded within 60 seconds, restart
# the browser (up to 3 tries). If it still has not loaded, end this X session
# so the tty1 autologin starts a fresh one. Poll workers never need to press
# a key.
ATTEMPT=1
while [ "${ATTEMPT}" -le 3 ]; do
  start_kiosk_browser
  LOADED=0
  SECONDS_WAITED=0
  while [ "${SECONDS_WAITED}" -lt 60 ]; do
    if kiosk_page_loaded; then
      LOADED=1
      break
    fi
    if ! kill -0 "${KIOSK_PID}" 2>/dev/null; then
      break
    fi
    sleep 2
    SECONDS_WAITED=$(( SECONDS_WAITED + 2 ))
  done
  if [ "${LOADED}" -eq 1 ]; then
    wait "${KIOSK_PID}"
    exit $?
  fi
  echo "rbo kiosk: precinct page not loaded after attempt ${ATTEMPT}; restarting browser" >&2
  kill "${KIOSK_PID}" 2>/dev/null || true
  pkill -u kiosk -f -- '--user-data-dir=/tmp/rbo-kiosk' 2>/dev/null || true
  wait "${KIOSK_PID}" 2>/dev/null || true
  sleep 2
  ATTEMPT=$(( ATTEMPT + 1 ))
done
echo "rbo kiosk: precinct page did not load; restarting the kiosk session" >&2
exit 0
EOF
chmod 755 "${CHROOT}/root/.xinitrc"
cat > "${CHROOT}/root/.bash_profile" <<'EOF'
if [ -z "${DISPLAY}" ] && [ "$(tty)" = "/dev/tty1" ]; then
  startx
fi
EOF

echo "==> pruning audio and unneeded kernel modules and rebuilding initramfs"
for kdir in "${CHROOT}"/lib/modules/*; do
  [[ -d "${kdir}/kernel" ]] || continue
  kver="$(basename "${kdir}")"
  # Remove entire sound subsystem and unneeded hardware driver trees while
  # preserving USB HID, USB storage, USB printers (usblp), USB scanners, and GPU/display.
  rm -rf \
    "${kdir}/kernel/sound" \
    "${kdir}/kernel/drivers/soundwire" \
    "${kdir}/kernel/drivers/media" \
    "${kdir}/kernel/drivers/net" \
    "${kdir}/kernel/drivers/bluetooth" \
    "${kdir}/kernel/drivers/firewire" \
    "${kdir}/kernel/drivers/thunderbolt" \
    "${kdir}/kernel/drivers/infiniband" \
    "${kdir}/kernel/drivers/isdn" \
    "${kdir}/kernel/drivers/atm" \
    "${kdir}/kernel/drivers/nfc" \
    "${kdir}/kernel/drivers/comedi" \
    "${kdir}/kernel/drivers/staging" \
    "${kdir}/kernel/drivers/iio" \
    "${kdir}/kernel/drivers/mtd" \
    "${kdir}/kernel/drivers/pcmcia" \
    "${kdir}/kernel/drivers/w1" \
    "${kdir}/kernel/drivers/target" \
    "${kdir}/kernel/drivers/nvdimm" \
    "${kdir}/kernel/drivers/ufs" \
    "${kdir}/kernel/drivers/vfio" \
    "${kdir}/kernel/drivers/xen" \
    "${kdir}/kernel/drivers/accessibility" \
    "${kdir}/kernel/drivers/input/joystick" \
    "${kdir}/kernel/drivers/input/gameport"
  # Prune unneeded network protocol stacks (preserve ipv4/core/netfilter for loopback & systemd).
  for net_sub in wireless mac80211 bluetooth nfc can rfkill atm ax25 batman-adv \
    ceph dccp ieee802154 l2tp mac802154 phonet rds rose rxrpc sctp tipc vmw_vsock \
    x25 9p sunrpc bridge openvswitch wireguard xfrm mpls nsh hsr qrtr smc \
    strparser tls wimax caif dsa ifb kcm lapb mctp netrom psample ife; do
    rm -rf "${kdir}/kernel/net/${net_sub}"
  done
  # Prune unused and network filesystems (preserve ext4, fat/exfat, isofs, squashfs, overlayfs).
  for fs_sub in 9p adfs affs afs befs bfs btrfs cachefiles ceph coda dlm ecryptfs \
    efs erofs f2fs freevxfs fscache gfs2 hfs hfsplus hpfs jffs2 jfs lockd minix \
    netfs nfs nfs_common nfsd nilfs2 ocfs2 omfs orangefs qnx4 qnx6 reiserfs romfs \
    smb sysv ubifs udf ufs vboxsf xfs zonefs cramfs; do
    rm -rf "${kdir}/kernel/fs/${fs_sub}"
  done
  if ! find "${kdir}/kernel/drivers/usb" -name 'usblp.ko*' | grep -q .; then
    echo "ERROR: USB printer driver usblp.ko missing after module pruning" >&2
    exit 1
  fi
  if [[ -d "${kdir}/kernel/sound" ]]; then
    echo "ERROR: kernel/sound still present after pruning" >&2
    exit 1
  fi
  chroot "${CHROOT}" depmod -a "${kver}"
  chroot "${CHROOT}" update-initramfs -u -k "${kver}"
done
chroot "${CHROOT}" apt-get clean
rm -rf "${CHROOT}/var/lib/apt/lists/"*

# Kernel command line: no splash networking helpers, live boot into RAM.
KERNEL="$(find "${CHROOT}/boot" -maxdepth 1 -type f -name 'vmlinuz-*' | sort | head -n1)"
INITRD="$(find "${CHROOT}/boot" -maxdepth 1 -type f -name 'initrd.img-*' | sort | head -n1)"
cp "${KERNEL}" "${WORK_DIR}/iso/live/vmlinuz"
cp "${INITRD}" "${WORK_DIR}/iso/live/initrd.img"

echo "==> hashing staged liboqs.so inside the chroot"
LIBOQS_SO_PATH="${CHROOT}/usr/local/lib/liboqs.so"
if [[ ! -e "${LIBOQS_SO_PATH}" ]]; then
  echo "live image is missing the staged liboqs.so runtime" >&2
  exit 1
fi
LIBOQS_SO_SHA256="$(chroot "${CHROOT}" sha256sum /usr/local/lib/liboqs.so | awk '{print $1}')"
if [[ ! "${LIBOQS_SO_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "failed to compute SHA-256 of staged liboqs.so" >&2
  exit 1
fi

echo "==> generating reproducible JSON SBOM"
python3 "${BUILD_DIR}/generate-sbom.py" \
  --chroot "${CHROOT}" \
  --version "${VERSION}" \
  --arch "${ARCH}" \
  --liboqs-pin "${BUILD_DIR}/liboqs.pin" \
  --liboqs-so-sha256 "${LIBOQS_SO_SHA256}" \
  --snapshot-stamp "${SNAPSHOT_STAMP}" \
  --security-snapshot-stamp "${SECURITY_SNAPSHOT_STAMP}" \
  --output "${OUT_DIR}/${IMAGE_NAME}.sbom.json"
install -D -m 0644 "${OUT_DIR}/${IMAGE_NAME}.sbom.json" "${CHROOT}/opt/republic-ballot-os/sbom.json"

echo "==> building deterministic SquashFS"
cleanup
trap - EXIT
build_squashfs() {
  # mksquashfs 4.6.1 errors if -mkfs-time / -all-time are combined with
  # SOURCE_DATE_EPOCH. Older mksquashfs needs the explicit timestamp flags.
  # Unset the environment variable for this command and keep the flags so
  # both generations produce a deterministic image.
  env -u SOURCE_DATE_EPOCH mksquashfs "${CHROOT}" "${WORK_DIR}/iso/live/filesystem.squashfs" \
    -noappend -comp xz -Xbcj x86 -all-root \
    -mkfs-time "${SOURCE_DATE_EPOCH}" \
    -all-time "${SOURCE_DATE_EPOCH}"
}
build_squashfs

echo "==> embedding SquashFS SHA-256 and SHA3-256 verification manifest"
RBO_VERSION="${VERSION}" python3 - "${WORK_DIR}/iso/live/filesystem.squashfs" "${WORK_DIR}/iso/live/squashfs-manifest.json" "${OUT_DIR}" <<'PY'
import hashlib, json, os, pathlib, sys
sq = pathlib.Path(sys.argv[1])
manifest_out = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
h256 = hashlib.sha256()
h3 = hashlib.sha3_256()
size = 0
with sq.open('rb') as fh:
    while True:
        chunk = fh.read(1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        h256.update(chunk)
        h3.update(chunk)
d256 = h256.hexdigest()
d3 = h3.hexdigest()
payload = {
    'version': os.environ.get('RBO_VERSION', '0.1.6'),
    'file': 'filesystem.squashfs',
    'bytes': size,
    'sha256': d256,
    'sha3_256': d3,
}
manifest_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n', encoding='utf-8')
(out_dir / 'SQUASHFS-SHA256SUMS').write_text(f'{d256}  filesystem.squashfs\n', encoding='ascii')
(out_dir / 'SQUASHFS-SHA3-256SUMS').write_text(f'{d3}  filesystem.squashfs\n', encoding='ascii')
print(f'SquashFS bytes={size} sha256={d256} sha3_256={d3}')
PY
INITRD_OVERLAY="${WORK_DIR}/initrd-rbo-overlay"
rm -rf "${INITRD_OVERLAY}"
install -D -m 0644 "${WORK_DIR}/iso/live/squashfs-manifest.json" "${INITRD_OVERLAY}/etc/rbo/expected-squashfs.json"
(cd "${INITRD_OVERLAY}" && find etc -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -n -9) >> "${WORK_DIR}/iso/live/initrd.img"

cat > "${WORK_DIR}/iso/boot/grub/grub.cfg" <<EOF
set timeout=0
set default=0
menuentry "Republic Ballot OS ${VERSION}" {
  linux /live/vmlinuz boot=live toram components nomodeset ipv6.disable=1 net.ifnames=0 modprobe.blacklist=snd_hda_intel,snd_hda_codec,snd_hda_core,snd_pcm,snd,soundcore,pcspkr,snd_pcsp,snd_usb_audio,uvcvideo,videodev,firewire_core,thunderbolt,bluetooth,btusb,iwlwifi,cfg80211,mac80211
  initrd /live/initrd.img
}
EOF

echo "==> assembling hybrid BIOS + UEFI ISO"
ISO_PATH="${OUT_DIR}/${IMAGE_NAME}.iso"
rm -f "${ISO_PATH}"
# grub-mkrescue writes BIOS and UEFI El Torito images, a hybrid GRUB MBR, and
# a GPT EFI System partition. A failure here must abort; never emit a
# data-only ISO.
if ! grub-mkrescue -o "${ISO_PATH}" "${WORK_DIR}/iso" -- -volid "${VOLID}"; then
  echo "grub-mkrescue failed to produce a hybrid BIOS+UEFI ISO" >&2
  rm -f "${ISO_PATH}"
  exit 1
fi
if [[ ! -s "${ISO_PATH}" ]]; then
  echo "hybrid ISO was not written" >&2
  exit 1
fi

echo "==> verifying hybrid BIOS + UEFI boot records"
el_torito="$(xorriso -indev "${ISO_PATH}" -report_el_torito plain 2>/dev/null || true)"
system_area="$(xorriso -indev "${ISO_PATH}" -report_system_area plain 2>/dev/null || true)"
if ! grep -Eqi 'BIOS' <<<"${el_torito}"; then
  echo "ISO is missing a BIOS El Torito boot image" >&2
  echo "${el_torito}" >&2
  exit 1
fi
if ! grep -Eqi 'UEFI|EFI' <<<"${el_torito}"; then
  echo "ISO is missing a UEFI El Torito boot image" >&2
  echo "${el_torito}" >&2
  exit 1
fi
if ! grep -Eqi 'MBR|GRUB' <<<"${system_area}"; then
  echo "ISO is missing a hybrid GRUB MBR" >&2
  echo "${system_area}" >&2
  exit 1
fi
if ! grep -Eqi 'GPT|EFI' <<<"${system_area}"; then
  echo "ISO is missing a GPT EFI System partition" >&2
  echo "${system_area}" >&2
  exit 1
fi

echo "==> writing SHA256SUMS and SHA3-256 manifests"
(
  cd "${OUT_DIR}"
  sha256sum "${IMAGE_NAME}.iso" > SHA256SUMS
  python3 - "${IMAGE_NAME}.iso" <<'PY'
import hashlib, pathlib, sys
path = pathlib.Path(sys.argv[1])
digest = hashlib.sha3_256(path.read_bytes()).hexdigest()
pathlib.Path("SHA3-256SUMS").write_text(f"{digest}  {path.name}\n", encoding="ascii")
PY
)

echo "built ${OUT_DIR}/${IMAGE_NAME}.iso"
echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
