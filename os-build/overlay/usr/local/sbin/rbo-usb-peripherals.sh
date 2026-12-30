#!/bin/sh
# Register locally attached USB and IPP-USB printers and scanners.
# Discovery stays on localhost. mDNS, WS-Discovery, and CUPS browsing are
# not used. Missing hardware is not an error: the kiosk fails closed later
# if a scan or print is requested with no device.
set -eu

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
AIRSCAN_DIR="/etc/sane.d/airscan.d"
AIRSCAN_DROPIN="${AIRSCAN_DIR}/rbo-usb.conf"
STATE_DIR="/var/ipp-usb/dev"
LOCK_FILE="/run/rbo-usb-peripherals.lock"
DEFAULT_SET=0
tmp_airscan=""
tmp_lpinfo=""

log() {
  echo "rbo-usb-peripherals: $*"
}

# Invoked by the EXIT trap below.
# shellcheck disable=SC2317
cleanup() {
  if [ -n "${tmp_airscan}" ]; then
    rm -f "${tmp_airscan}"
  fi
  if [ -n "${tmp_lpinfo}" ]; then
    rm -f "${tmp_lpinfo}"
  fi
}

trap cleanup EXIT

# Serialize concurrent path-unit and udev triggers.
mkdir -p /run
exec 9>"${LOCK_FILE}"
if ! flock -w 30 9; then
  log "another USB registration is still running"
  exit 0
fi

sanitize_queue() {
  cleaned="$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-48)"
  while [ -n "${cleaned}" ]; do
    case "${cleaned}" in
      -*|_* ) cleaned="${cleaned#?}" ;;
      *) break ;;
    esac
  done
  if [ -z "${cleaned}" ]; then
    cleaned="rboUsb"
  fi
  printf '%s' "${cleaned}"
}

sanitize_airscan_name() {
  printf '%s' "$1" | tr -cd 'A-Za-z0-9 ._()-' | cut -c1-48
}

# Keep the IPP-USB port at the end of the queue name so two long device
# names cannot collide after the 48-character CUPS limit.
ipp_usb_queue_name() {
  name="$1"
  port="$2"
  short="$(printf '%s' "${name}" | tr ' ' '_' | tr -c 'A-Za-z0-9._-' '_' | cut -c1-36)"
  while [ -n "${short}" ]; do
    case "${short}" in
      -*|_* ) short="${short#?}" ;;
      *) break ;;
    esac
  done
  if [ -z "${short}" ]; then
    short="usb"
  fi
  sanitize_queue "rbo-${short}-${port}"
}

valid_ipp_usb_port() {
  port="$1"
  case "${port}" in
    ''|0*|*[!0-9]*) return 1 ;;
  esac
  [ "${#port}" -eq 5 ] || return 1
  [ "${port}" -ge 60000 ] && [ "${port}" -le 65535 ]
}

# Only accept IPP-USB queues on IPv4 loopback ports 60000-65535.
# Arbitrary localhost URIs, including file: and other local listeners,
# are rejected so cupsd cannot be pointed at an attacker-controlled port.
valid_local_ipp_uri() {
  uri="$1"
  port=""
  case "${uri}" in
    ipp://127.0.0.1:*/ipp/print)
      port="${uri#ipp://127.0.0.1:}"
      port="${port%/ipp/print}"
      ;;
    *)
      return 1
      ;;
  esac
  valid_ipp_usb_port "${port}"
}

valid_local_usb_uri() {
  uri="$1"
  [ -n "${uri}" ] || return 1
  case "${uri}" in
    -*) return 1 ;;
  esac
  printf '%s' "${uri}" | grep -Eq '^[A-Za-z0-9._~:/?#@!+,=%-]+$' || return 1
  printf '%s' "${uri}" | grep -Eq '^(usb://.+|hp:/usb/.+|gutenprint[^[:space:]]*usb[:/].+)$'
}

safe_model_string() {
  model="$1"
  [ -n "${model}" ] || return 1
  case "${model}" in
    -*) return 1 ;;
  esac
  printf '%s' "${model}" | grep -Eq '^[A-Za-z0-9 ._()+/-]+$'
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
  if ! valid_local_ipp_uri "${uri}"; then
    log "refusing non IPP-USB loopback URI"
    return 1
  fi
  if queue_exists "${queue}"; then
    ensure_default "${queue}"
    return 0
  fi
  attempt=1
  while [ "${attempt}" -le 5 ]; do
    err="$(lpadmin -p "${queue}" -E -v "${uri}" -m everywhere 2>&1 >/dev/null)" && {
      log "added IPP Everywhere queue ${queue} -> ${uri}"
      ensure_default "${queue}"
      return 0
    }
    # The IPP-USB endpoint can still be starting when the device is first seen.
    log "IPP Everywhere queue attempt ${attempt} for ${uri} failed: ${err}"
    attempt=$((attempt + 1))
    sleep 2
  done
  # Fall back to a driverless PPD generated from the printer itself.
  if command -v driverless >/dev/null 2>&1; then
    ppd="/run/rbo-${queue}.ppd"
    if driverless "${uri}" > "${ppd}" 2>/dev/null && [ -s "${ppd}" ] && lpadmin -p "${queue}" -E -v "${uri}" -P "${ppd}" >/dev/null 2>&1; then
      rm -f "${ppd}"
      log "added driverless queue ${queue} -> ${uri}"
      ensure_default "${queue}"
      return 0
    fi
    rm -f "${ppd}"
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
  if safe_model_string "${model}" && command -v lpinfo >/dev/null 2>&1; then
    driver="$(lpinfo --make-and-model "${model}" -m 2>/dev/null | awk 'NR==1 { print $1 }')"
    case "${driver}" in
      ''|-*|*[!A-Za-z0-9._:/-]*) driver="" ;;
    esac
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
  mkdir -p "${AIRSCAN_DIR}"
  tmp_airscan="$(mktemp "${AIRSCAN_DIR}/rbo-usb.conf.XXXXXX")"
  {
    echo "# Generated at runtime from IPP-USB localhost endpoints."
    echo "[devices]"
  } > "${tmp_airscan}"

  if [ -d "${STATE_DIR}" ]; then
    for state in "${STATE_DIR}"/*.state; do
      [ -f "${state}" ] || continue
      port="$(sed -n 's/^[[:space:]]*http-port[[:space:]]*=[[:space:]]*//p' "${state}" | head -n1 | tr -d '[:space:]')"
      raw_name="$(sed -n 's/^[[:space:]]*dns-sd-name[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "${state}" | head -n1)"
      if ! valid_ipp_usb_port "${port}"; then
        log "skipping IPP-USB state with invalid port"
        continue
      fi
      name="$(sanitize_airscan_name "${raw_name}")"
      if [ -z "${name}" ]; then
        name="IPP-USB-${port}"
      fi
      queue="$(ipp_usb_queue_name "${name}" "${port}")"
      add_ipp_queue "${queue}" "ipp://127.0.0.1:${port}/ipp/print" || true
      printf '"%s" = http://127.0.0.1:%s/eSCL, eSCL\n' "${name}" "${port}" >> "${tmp_airscan}"
      log "registered eSCL scanner ${name} on 127.0.0.1:${port}"
    done
  fi

  chmod 0644 "${tmp_airscan}"
  mv -f "${tmp_airscan}" "${AIRSCAN_DROPIN}"
  tmp_airscan=""
}

register_classic_usb() {
  command -v lpinfo >/dev/null 2>&1 || return 0
  tmp_lpinfo="$(mktemp /run/rbo-lpinfo.XXXXXX)"
  lpinfo -v >"${tmp_lpinfo}" 2>/dev/null || true
  while read -r kind uri rest; do
    [ "${kind}" = "direct" ] || continue
    case "${uri}" in
      file:*)
        continue
        ;;
    esac
    if ! valid_local_usb_uri "${uri}"; then
      continue
    fi
    queue="$(sanitize_queue "rbo-$(printf '%s' "${uri}" | sed 's/[^A-Za-z0-9._-]/_/g')")"
    model="$(printf '%s' "${rest}" | sed 's/^"//; s/"$//')"
    add_usb_queue "${queue}" "${uri}" "${model}" || true
  done < "${tmp_lpinfo}"
  rm -f "${tmp_lpinfo}"
  tmp_lpinfo=""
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
