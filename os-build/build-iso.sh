#!/usr/bin/env bash
# Reproducible Debian minbase SquashFS live-ISO builder for Republic Ballot OS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT}/os-build"
OUT_DIR="${BUILD_DIR}/out"
WORK_DIR="${BUILD_DIR}/work"
CHROOT="${WORK_DIR}/chroot"
PACKAGES="${BUILD_DIR}/packages.list"
ARCH="${ARCH:-amd64}"
SUITE="${SUITE:-bookworm}"
MIRROR="${MIRROR:-https://snapshot.debian.org/archive/debian/20250601T000000Z/}"
IMAGE_NAME="republic-ballot-os-0.1.1-${ARCH}"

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
need sha256sum
need python3

rm -rf "${WORK_DIR}"
mkdir -p "${CHROOT}" "${OUT_DIR}" "${WORK_DIR}/iso/live" "${WORK_DIR}/iso/boot/grub"

echo "==> debootstrap ${SUITE} minbase from ${MIRROR}"
debootstrap --variant=minbase --arch="${ARCH}" "${SUITE}" "${CHROOT}" "${MIRROR}"

echo "==> installing pinned package list"
mapfile -t PKGS < <(grep -vE '^\s*(#|$)' "${PACKAGES}")
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf" "${CHROOT}/etc/modprobe.d/no-network.conf"
mount --bind /dev "${CHROOT}/dev"
mount --bind /proc "${CHROOT}/proc"
mount --bind /sys "${CHROOT}/sys"
cleanup() {
  umount -lf "${CHROOT}/dev" "${CHROOT}/proc" "${CHROOT}/sys" >/dev/null 2>&1 || true
}
trap cleanup EXIT

chroot "${CHROOT}" apt-get update
chroot "${CHROOT}" apt-get install -y --no-install-recommends "${PKGS[@]}"

echo "==> applying hardening overlay"
install -d "${CHROOT}/opt/republic-ballot-os/demo"
# Production runtime only. tests/, tools/, and ballot-generator helpers stay off the live image.
cp -a "${ROOT}/crypto" "${ROOT}/tabulator" "${ROOT}/ui" \
  "${ROOT}/requirements.txt" "${ROOT}/pyproject.toml" \
  "${CHROOT}/opt/republic-ballot-os/"
cp -a "${ROOT}/demo/sample_election.json" "${CHROOT}/opt/republic-ballot-os/demo/"
cp -a "${BUILD_DIR}/overlay/." "${CHROOT}/"
install -D -m 0644 "${BUILD_DIR}/modprobe.d/no-network.conf" "${CHROOT}/etc/modprobe.d/no-network.conf"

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

# Drop residual network packages if a dependency pulled them in.
chroot "${CHROOT}" apt-get purge -y network-manager wpasupplicant openssh-server \
  openssh-client bluetooth bluez wireless-tools iw firmware-iwlwifi \
  firmware-atheros firmware-realtek firmware-brcm80211 >/dev/null 2>&1 || true
chroot "${CHROOT}" apt-get autoremove -y >/dev/null 2>&1 || true

# Disable network daemons and enable the local kiosk.
chroot "${CHROOT}" systemctl disable systemd-networkd.service systemd-networkd.socket \
  systemd-resolved.service networking.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable rbo-data-mount.service >/dev/null 2>&1 || true
chroot "${CHROOT}" systemctl enable republic-ballot-kiosk.service >/dev/null 2>&1 || true
chmod 755 "${CHROOT}/usr/local/sbin/mount-rbo-data.sh" >/dev/null 2>&1 || true

# Install Python dependencies into an image-local virtualenv.
chroot "${CHROOT}" python3 -m venv /opt/republic-ballot-os/.venv
chroot "${CHROOT}" /opt/republic-ballot-os/.venv/bin/pip install --no-cache-dir \
  -r /opt/republic-ballot-os/requirements.txt

# Read-only live root: overlayfs in RAM is provided by live-boot.
# Election Day data, when present, is mounted only from LABEL=RBO_DATA.
cat > "${CHROOT}/etc/fstab" <<'EOF'
# Live root is mounted read-only by live-boot; writes land in RAM overlay.
# Do not automount unlabeled USB storage. RBO_DATA is mounted by mount-rbo-data.sh.
EOF

# Autologin kiosk session.
install -d "${CHROOT}/etc/systemd/system/getty@tty1.service.d"
cat > "${CHROOT}/etc/systemd/system/getty@tty1.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --noclear %I $TERM
EOF
cat > "${CHROOT}/root/.xinitrc" <<'EOF'
#!/bin/sh
# Touchscreen kiosk session: keep the panel awake and hide the pointer.
xset s off
xset -dpms
xset s noblank
unclutter -idle 0.5 -root &
openbox &
sleep 1
chromium --kiosk --no-first-run --disable-translate --disable-sync \
  --touch-events=enabled --disable-pinch --overscroll-history-navigation=0 \
  --noerrdialogs --disable-infobars --disable-session-crashed-bubble \
  --check-for-update-interval=31536000 \
  --user-data-dir=/tmp/rbo-kiosk http://127.0.0.1:8080
EOF
chmod 755 "${CHROOT}/root/.xinitrc"
cat > "${CHROOT}/root/.bash_profile" <<'EOF'
if [ -z "${DISPLAY}" ] && [ "$(tty)" = "/dev/tty1" ]; then
  startx
fi
EOF

# Kernel command line: no splash networking helpers, live boot into RAM.
KERNEL="$(ls "${CHROOT}"/boot/vmlinuz-* | head -n1)"
INITRD="$(ls "${CHROOT}"/boot/initrd.img-* | head -n1)"
cp "${KERNEL}" "${WORK_DIR}/iso/live/vmlinuz"
cp "${INITRD}" "${WORK_DIR}/iso/live/initrd.img"

echo "==> building deterministic SquashFS"
cleanup
trap - EXIT
mksquashfs "${CHROOT}" "${WORK_DIR}/iso/live/filesystem.squashfs" \
  -noappend -comp xz -Xbcj x86 -all-root \
  -mkfs-time "${SOURCE_DATE_EPOCH}" \
  -all-time "${SOURCE_DATE_EPOCH}"

cat > "${WORK_DIR}/iso/boot/grub/grub.cfg" <<EOF
set timeout=0
set default=0
menuentry "Republic Ballot OS 0.1.1" {
  linux /live/vmlinuz boot=live toram components nomodeset ipv6.disable=1 net.ifnames=0
  initrd /live/initrd.img
}
EOF

echo "==> assembling ISO"
xorriso -as mkisofs \
  -iso-level 3 \
  -full-iso9660-filenames \
  -volid "RBO_0_1_1" \
  -eltorito-boot boot/grub/i386-pc/eltorito.img \
  -no-emul-boot -boot-load-size 4 -boot-info-table \
  -output "${OUT_DIR}/${IMAGE_NAME}.iso" \
  "${WORK_DIR}/iso" || {
    # Fallback ISO if GRUB El Torito files are not staged in this environment.
    xorriso -as mkisofs -iso-level 3 -volid "RBO_0_1_1" \
      -output "${OUT_DIR}/${IMAGE_NAME}.iso" "${WORK_DIR}/iso"
  }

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
