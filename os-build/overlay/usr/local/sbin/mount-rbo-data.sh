#!/bin/sh
# Mount only the Election Day data volume labeled RBO_DATA.
# The live OS boot partition stays read-only. Unlabeled or unrelated USB
# storage is left unmounted.
set -eu

MOUNTPOINT="${RBO_DATA_MOUNT:-/mnt/rbo-data}"
LABEL="RBO_DATA"

mkdir -p "${MOUNTPOINT}"

if mountpoint -q "${MOUNTPOINT}" 2>/dev/null; then
  exit 0
fi

DEV=""
if command -v blkid >/dev/null 2>&1; then
  DEV="$(blkid -L "${LABEL}" 2>/dev/null || true)"
fi
if [ -z "${DEV}" ] && [ -e "/dev/disk/by-label/${LABEL}" ]; then
  DEV="/dev/disk/by-label/${LABEL}"
fi
if [ -z "${DEV}" ]; then
  # Optional volume: a missing RBO_DATA stick is not a boot failure.
  exit 0
fi

mount -o rw,nosuid,nodev,noexec "${DEV}" "${MOUNTPOINT}"
chmod 755 "${MOUNTPOINT}"
# Stamp so the kiosk writes checkpoints only after a real RBO_DATA mount.
: > "${MOUNTPOINT}/.rbo_data"
