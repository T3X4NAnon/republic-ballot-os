#!/bin/sh
# Mount only the Election Day data volume labeled RBO_DATA.
# The live OS boot partition stays read-only. Unlabeled or unrelated USB
# storage is left unmounted.
set -eu

MOUNTPOINT="${RBO_DATA_MOUNT:-/mnt/rbo-data}"
LABEL="RBO_DATA"
MOUNT_OPTS="rw,nosuid,nodev,noexec"

refuse() {
  echo "mount-rbo-data.sh: $*" >&2
  exit 1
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
  if command -v blkid >/dev/null 2>&1; then
    candidate="$(blkid -L "${LABEL}" -o device 2>/dev/null || true)"
    if [ -z "${candidate}" ]; then
      candidate="$(blkid -L "${LABEL}" 2>/dev/null || true)"
    fi
  fi
  if [ -z "${candidate}" ] && [ -e "/dev/disk/by-label/${LABEL}" ]; then
    candidate="/dev/disk/by-label/${LABEL}"
  fi
  printf '%s\n' "${candidate}"
}

DEV="$(resolve_label_device)"
if [ -z "${DEV}" ]; then
  # Optional volume: a missing RBO_DATA stick is not a boot failure.
  exit 0
fi

# Follow the by-label symlink once, then require a real block device under /dev.
if [ ! -e "${DEV}" ]; then
  refuse "RBO_DATA device path does not exist: ${DEV}"
fi
REAL="$(readlink -f "${DEV}" 2>/dev/null || true)"
if [ -z "${REAL}" ]; then
  refuse "could not resolve RBO_DATA device path"
fi
case "${REAL}" in
  /dev/*) ;;
  *) refuse "resolved RBO_DATA path is outside /dev: ${REAL}" ;;
esac
if [ -L "${REAL}" ]; then
  refuse "resolved RBO_DATA path is still a symlink: ${REAL}"
fi
if [ ! -b "${REAL}" ]; then
  refuse "resolved RBO_DATA path is not a block device: ${REAL}"
fi

if command -v blkid >/dev/null 2>&1; then
  actual_label="$(blkid -o value -s LABEL "${REAL}" 2>/dev/null || true)"
  if [ "${actual_label}" != "${LABEL}" ]; then
    refuse "device ${REAL} is not labeled ${LABEL}"
  fi
fi

mount -o "${MOUNT_OPTS}" "${REAL}" "${MOUNTPOINT}"

if command -v findmnt >/dev/null 2>&1; then
  mounted_opts="$(findmnt -n -o OPTIONS --target "${MOUNTPOINT}" 2>/dev/null || true)"
  echo "${mounted_opts}" | grep -Eq '(^|,)nosuid(,|$)' || refuse "mounted volume is missing nosuid"
  echo "${mounted_opts}" | grep -Eq '(^|,)nodev(,|$)' || refuse "mounted volume is missing nodev"
  echo "${mounted_opts}" | grep -Eq '(^|,)noexec(,|$)' || refuse "mounted volume is missing noexec"
fi

chmod 755 "${MOUNTPOINT}"
# Stamp so the kiosk writes durable state only after a real RBO_DATA mount.
# Create the stamp as a regular file; refuse to follow a pre-existing symlink.
if [ -L "${MOUNTPOINT}/.rbo_data" ]; then
  refuse "refusing symlink stamp ${MOUNTPOINT}/.rbo_data"
fi
: > "${MOUNTPOINT}/.rbo_data"
