#!/bin/sh
# Mount only the Election Day data volume labeled RBO_DATA.
# The live OS boot partition stays read-only. Unlabeled or unrelated USB
# storage is left unmounted.
#
# Republic Ballot OS uses ONE single 32 GB USB stick only. RBO_DATA is
# provisioned and mounted exclusively on a partition of the exact physical USB
# drive that booted Republic Ballot OS. If that drive has no RBO_DATA
# partition, one is created in its trailing unallocated space (never touching
# internal drives or unrelated USB sticks). An RBO_DATA volume on any other
# USB stick or block device is refused, logged, and never mounted, so there is
# no second USB stick injection surface. There is deliberately no label-based
# fallback lookup: only the device chosen by tabulator.rbo_provision is used.
set -eu

MOUNTPOINT="${RBO_DATA_MOUNT:-/mnt/rbo-data}"
LABEL="RBO_DATA"
MOUNT_OPTS="rw,nosuid,nodev,noexec"
AUTO_PROVISION="${RBO_AUTO_PROVISION:-1}"

refuse() {
  echo "mount-rbo-data.sh: $*" >&2
  exit 1
}

auto_provision_disabled() {
  flag="$(printf '%s' "${AUTO_PROVISION}" | tr '[:upper:]' '[:lower:]')"
  case "${flag}" in
    0|false|no) return 0 ;;
    *) return 1 ;;
  esac
}

# Mountpoint must be an absolute path with no parent-directory segments and
# must not itself be a symlink. This keeps a hostile RBO_DATA_MOUNT from
# redirecting the Election Day volume.
case "${MOUNTPOINT}" in
  /*) ;;
  *) refuse "mountpoint must be an absolute path" ;;
esac
case "${MOUNTPOINT}" in
  *..*) refuse "mountpoint must not contain .." ;;
esac
if [ -L "${MOUNTPOINT}" ]; then
  refuse "refusing symlink mountpoint ${MOUNTPOINT}"
fi

mkdir -p "${MOUNTPOINT}"

if [ -L "${MOUNTPOINT}" ]; then
  refuse "refusing symlink mountpoint ${MOUNTPOINT}"
fi
if [ ! -d "${MOUNTPOINT}" ]; then
  refuse "mountpoint is not a directory: ${MOUNTPOINT}"
fi

if mountpoint -q "${MOUNTPOINT}" 2>/dev/null; then
  exit 0
fi

resolve_label_device() {
  candidate=""
  if [ -x /opt/republic-ballot-os/.venv/bin/python ]; then
    # rbo_provision logs any refused RBO_DATA device on stderr (system journal).
    if auto_provision_disabled; then
      echo "mount-rbo-data.sh: RBO_AUTO_PROVISION=${AUTO_PROVISION}; resolving existing RBO_DATA only" >&2
      candidate="$(PYTHONPATH=/opt/republic-ballot-os /opt/republic-ballot-os/.venv/bin/python -m tabulator.rbo_provision --print-device --no-provision || true)"
    else
      candidate="$(PYTHONPATH=/opt/republic-ballot-os /opt/republic-ballot-os/.venv/bin/python -m tabulator.rbo_provision --print-device || true)"
    fi
  else
    echo "mount-rbo-data.sh: refusing to mount: rbo_provision is unavailable" >&2
  fi
  printf "%s\n" "${candidate}"
}

DEV="$(resolve_label_device)"
if [ -z "${DEV}" ]; then
  # A missing RBO_DATA partition is not a boot failure; the kiosk shows storage status.
  exit 0
fi

# Reject a symlink device path before resolving it, then require a real block
# device under /dev.
if [ ! -e "${DEV}" ]; then
  refuse "RBO_DATA device path does not exist: ${DEV}"
fi
if [ -L "${DEV}" ]; then
  refuse "refusing symlink RBO_DATA device path: ${DEV}"
fi
REAL="$(readlink -f "${DEV}" 2>/dev/null || true)"
if [ -z "${REAL}" ]; then
  refuse "could not resolve RBO_DATA device path"
fi
case "${REAL}" in
  /dev/*) ;;
  *) refuse "resolved RBO_DATA path is outside /dev: ${REAL}" ;;
esac
if [ ! -b "${REAL}" ]; then
  refuse "resolved RBO_DATA path is not a block device: ${REAL}"
fi

if ! command -v blkid >/dev/null 2>&1; then
  refuse "blkid is required to verify the RBO_DATA label and filesystem type"
fi

actual_label="$(blkid -o value -s LABEL "${REAL}" 2>/dev/null || true)"
if [ "${actual_label}" != "${LABEL}" ]; then
  refuse "device ${REAL} is not labeled ${LABEL}"
fi

actual_type="$(blkid -o value -s TYPE "${REAL}" 2>/dev/null || true)"
if [ "${actual_type}" != "ext4" ]; then
  refuse "device ${REAL} filesystem type is not ext4"
fi

mount -t ext4 -o "${MOUNT_OPTS}" "${REAL}" "${MOUNTPOINT}"

if command -v findmnt >/dev/null 2>&1; then
  mounted_opts="$(findmnt -n -o OPTIONS --target "${MOUNTPOINT}" 2>/dev/null || true)"
  echo "${mounted_opts}" | grep -Eq "(^|,)nosuid(,|$)" || refuse "mounted volume is missing nosuid"
  echo "${mounted_opts}" | grep -Eq "(^|,)nodev(,|$)" || refuse "mounted volume is missing nodev"
  echo "${mounted_opts}" | grep -Eq "(^|,)noexec(,|$)" || refuse "mounted volume is missing noexec"
fi

chmod 755 "${MOUNTPOINT}"
# Stamp so the kiosk writes durable state only after a real RBO_DATA mount.
# Create the stamp as a regular file; refuse to follow a pre-existing symlink.
if [ -L "${MOUNTPOINT}/.rbo_data" ]; then
  refuse "refusing symlink stamp ${MOUNTPOINT}/.rbo_data"
fi
: > "${MOUNTPOINT}/.rbo_data"
