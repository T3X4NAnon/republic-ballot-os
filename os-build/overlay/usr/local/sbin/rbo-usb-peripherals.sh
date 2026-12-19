#!/bin/sh
# Register locally attached USB and IPP-USB printers and scanners.
# Discovery stays on localhost. mDNS, WS-Discovery, and CUPS browsing are
# not used. Missing hardware is not an error: the kiosk fails closed later
# if a scan or print is requested with no device.
set -eu

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
AIRSCAN_DROPIN="/etc/sane.d/airscan.d/rbo-usb.conf"
STATE_DIR="/var/ipp-usb/dev"
DEFAULT_SET=0

log() {
  echo "rbo-usb-peripherals: $*"
}

sanitize_queue() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-48
}

wait_for_cups() {
  i=0
  while [ "$i" -lt 20 ]; do
    if lpstat -r >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.25
  done
  return 1
}

queue_exists() {
  lpstat -p "$1" >/dev/null 2>&1
}

ensure_default() {
  queue="$1"
  if [ "${DEFAULT_SET}" -eq 0 ]; then
    lpadmin -d "${queue}" >/dev/null 2>&1 || true
    DEFAULT_SET=1
  fi
}

add_ipp_queue() {
  queue="$1"
  uri="$2"
  if queue_exists "${queue}"; then
    ensure_default "${queue}"
    return 0
  fi
  if lpadmin -p "${queue}" -E -v "${uri}" -m everywhere >/dev/null 2>&1; then
    log "added IPP Everywhere queue ${queue} -> ${uri}"
    ensure_default "${queue}"
    return 0
  fi
  log "could not create IPP Everywhere queue for ${uri}"
  return 1
}

add_usb_queue() {
  queue="$1"
  uri="$2"
  model="$3"
  if queue_exists "${queue}"; then
    ensure_default "${queue}"
    return 0
  fi
  driver=""
  if [ -n "${model}" ] && command -v lpinfo >/dev/null 2>&1; then
    driver="$(lpinfo --make-and-model "${model}" -m 2>/dev/null | awk 'NR==1 { print $1 }')"
  fi
  if [ -n "${driver}" ] && lpadmin -p "${queue}" -E -v "${uri}" -m "${driver}" >/dev/null 2>&1; then
    log "added USB queue ${queue} with driver ${driver}"
    ensure_default "${queue}"
    return 0
  fi
  if lpadmin -p "${queue}" -E -v "${uri}" -m everywhere >/dev/null 2>&1; then
    log "added USB queue ${queue} with IPP Everywhere"
    ensure_default "${queue}"
    return 0
  fi
  log "could not create USB queue for ${uri}"
  return 1
}

register_ipp_usb() {
  mkdir -p /etc/sane.d/airscan.d
  tmp_airscan="$(mktemp)"
  {
    echo "# Generated at runtime from IPP-USB localhost endpoints."
    echo "[devices]"
  } > "${tmp_airscan}"

  if [ ! -d "${STATE_DIR}" ]; then
    mv "${tmp_airscan}" "${AIRSCAN_DROPIN}"
    return 0
  fi

  for state in "${STATE_DIR}"/*.state; do
    [ -f "${state}" ] || continue
    port="$(sed -n 's/^[[:space:]]*http-port[[:space:]]*=[[:space:]]*//p' "${state}" | head -n1 | tr -d '[:space:]')"
    name="$(sed -n 's/^[[:space:]]*dns-sd-name[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "${state}" | head -n1)"
    [ -n "${port}" ] || continue
    case "${port}" in
      ''|*[!0-9]*) continue ;;
    esac
    [ -n "${name}" ] || name="IPP-USB-${port}"
    queue="$(sanitize_queue "rbo-${name}-${port}")"
    add_ipp_queue "${queue}" "ipp://localhost:${port}/ipp/print" || true
    printf '"%s" = http://127.0.0.1:%s/eSCL, eSCL\n' "${name}" "${port}" >> "${tmp_airscan}"
    log "registered eSCL scanner ${name} on 127.0.0.1:${port}"
  done

  mv "${tmp_airscan}" "${AIRSCAN_DROPIN}"
}

register_classic_usb() {
  command -v lpinfo >/dev/null 2>&1 || return 0
  tmp_lpinfo="$(mktemp)"
  lpinfo -v >"${tmp_lpinfo}" 2>/dev/null || true
  while read -r kind uri rest; do
    [ "${kind}" = "direct" ] || continue
    case "${uri}" in
      usb://*|hp:/usb/*|gutenprint*usb*)
        ;;
      *)
        continue
        ;;
    esac
    queue="$(sanitize_queue "rbo-$(printf '%s' "${uri}" | sed 's/[^A-Za-z0-9._-]/_/g')")"
    model="$(printf '%s' "${rest}" | sed 's/^"//; s/"$//')"
    add_usb_queue "${queue}" "${uri}" "${model}" || true
  done < "${tmp_lpinfo}"
  rm -f "${tmp_lpinfo}"
}

if ! wait_for_cups; then
  log "CUPS is not ready; USB queues will be registered on the next plug event"
  exit 0
fi

if lpstat -d 2>/dev/null | grep -q 'system default destination:'; then
  DEFAULT_SET=1
fi

register_ipp_usb
register_classic_usb
exit 0
