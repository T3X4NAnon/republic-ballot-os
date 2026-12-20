#!/bin/sh
# Boot-time OS SquashFS hash self-verification.
# Runs before republic-ballot-kiosk.service. Any mismatch halts kiosk startup.
set -eu

PY="/opt/republic-ballot-os/.venv/bin/python"
if [ ! -x "$PY" ]; then
  PY="python3"
fi

if ! PYTHONPATH=/opt/republic-ballot-os "$PY" -m tabulator.os_verify --status-out /run/rbo-os-verify.json; then
  {
    echo ""
    echo "========================================================================"
    echo "  CRITICAL: REPUBLIC BALLOT OS INTEGRITY VERIFICATION FAILED"
    echo "  Live filesystem.squashfs SHA-256 / SHA3-256 did not match expected"
    echo "  build manifest. Kiosk startup has been HALTED."
    echo "  Do not use this USB media for tabulation. Re-flash and verify hashes"
    echo "  on a separate computer before retrying."
    echo "========================================================================"
    echo ""
  } >&2
  if [ -w /dev/tty1 ]; then
    {
      echo ""
      echo "========================================================================"
      echo "  CRITICAL: REPUBLIC BALLOT OS INTEGRITY VERIFICATION FAILED"
      echo "  Kiosk startup HALTED. See /run/rbo-os-verify.json for details."
      echo "========================================================================"
      echo ""
    } > /dev/tty1 || true
  fi
  exit 1
fi
