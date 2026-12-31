#!/bin/sh
# Queue a USB block-device insertion for the Republic Ballot OS kiosk.
# The kiosk classifies the device, ignores the authorized boot stick and
# non-storage peripherals, keeps unauthorized storage unmounted, and
# records a tamper-evident audit event when a drive is blocked.
set -eu
umask 077

KERNEL_NAME="${1:-}"
case "${KERNEL_NAME}" in
  ''|*[!A-Za-z0-9._+-]*)
    echo "rbo-usb-storage-watch.sh: invalid kernel device name" >&2
    exit 1
    ;;
esac

PY="/opt/republic-ballot-os/.venv/bin/python"
if [ ! -x "${PY}" ]; then
  PY="python3"
fi

export PYTHONPATH="/opt/republic-ballot-os${PYTHONPATH:+:${PYTHONPATH}}"
export RBO_USB_GUARD=1
exec "${PY}" -m tabulator.usb_guard --kernel-name "${KERNEL_NAME}" --enqueue
