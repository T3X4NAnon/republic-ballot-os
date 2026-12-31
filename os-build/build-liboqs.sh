#!/usr/bin/env bash
# Download, verify, and build the pinned constant-time liboqs ML-DSA-87 / ML-DSA-65 runtime.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="${ROOT}/os-build/liboqs.pin"
PREFIX="/usr/local"
STAGE_RUNTIME=""
WORK="${TMPDIR:-/tmp}/rbo-liboqs-build"

usage() {
  cat <<'EOF'
Usage:
  os-build/build-liboqs.sh [--prefix /usr/local]
  os-build/build-liboqs.sh --stage-runtime DESTDIR
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="${2:-}"
      shift 2
      ;;
    --stage-runtime)
      STAGE_RUNTIME="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 1
      ;;
  esac
done

# shellcheck disable=SC1090
source "${PIN}"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required tool: $1" >&2
    exit 1
  }
}

need cmake
need make
need python3
need sha256sum
need tar
if ! command -v gcc >/dev/null 2>&1 && ! command -v cc >/dev/null 2>&1; then
  echo "missing required tool: gcc or cc" >&2
  exit 1
fi

mkdir -p "${WORK}"
TARBALL="${WORK}/liboqs-${LIBOQS_VERSION}.tar.gz"
SRC_DIR="${WORK}/liboqs-${LIBOQS_VERSION}"
BUILD_DIR="${WORK}/build"
INSTALL_DIR="${WORK}/prefix"

echo "==> fetching pinned liboqs ${LIBOQS_VERSION}"
python3 - "${LIBOQS_TARBALL_URL}" "${TARBALL}" <<'PY'
import sys
import urllib.request

url, dest = sys.argv[1], sys.argv[2]
urllib.request.urlretrieve(url, dest)
PY

echo "==> verifying liboqs tarball SHA-256"
actual="$(sha256sum "${TARBALL}" | awk '{print $1}')"
if [[ "${actual}" != "${LIBOQS_SHA256}" ]]; then
  echo "liboqs tarball SHA-256 mismatch: expected ${LIBOQS_SHA256}, got ${actual}" >&2
  exit 1
fi

rm -rf "${SRC_DIR}" "${BUILD_DIR}" "${INSTALL_DIR}"
tar -xzf "${TARBALL}" -C "${WORK}"
if [[ ! -d "${SRC_DIR}" ]]; then
  echo "liboqs tarball did not extract to ${SRC_DIR}" >&2
  exit 1
fi

echo "==> building constant-time liboqs ML-DSA-87 (CNSA 2.0) + ML-DSA-65"
cmake -S "${SRC_DIR}" -B "${BUILD_DIR}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}" \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_MINIMAL_BUILD="${LIBOQS_MINIMAL_BUILD}" \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=ON
cmake --build "${BUILD_DIR}" -j"$(nproc)"
cmake --install "${BUILD_DIR}"

runtime_src="${INSTALL_DIR}/lib"
if [[ ! -e "${runtime_src}/liboqs.so" ]]; then
  runtime_src="${INSTALL_DIR}/lib64"
fi
if [[ ! -e "${runtime_src}/liboqs.so" ]]; then
  echo "liboqs shared library was not installed" >&2
  exit 1
fi

install_runtime() {
  local dest="$1"
  install -d "${dest}"
  # Copy the real shared object and the SONAME links only. Headers, cmake
  # files, and static archives stay off the live image.
  cp -a "${runtime_src}/liboqs.so"* "${dest}/"
}

if [[ -n "${STAGE_RUNTIME}" ]]; then
  echo "==> staging liboqs runtime into ${STAGE_RUNTIME}"
  install_runtime "${STAGE_RUNTIME}"
  exit 0
fi

echo "==> installing liboqs runtime into ${PREFIX}"
install_runtime "${PREFIX}/lib"
if command -v ldconfig >/dev/null 2>&1; then
  ldconfig >/dev/null 2>&1 || true
fi
echo "installed ${PREFIX}/lib/liboqs.so"
