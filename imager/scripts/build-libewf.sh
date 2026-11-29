#!/usr/bin/env bash
# Builds libewf from the official libyal release tarball.
#
#   Windows : run inside the MSYS2 "UCRT64" shell   -> installs into /ucrt64
#   Linux   : run as a normal user                  -> installs into /usr/local (sudo for install)
#
# Environment overrides:
#   LIBEWF_VERSION  release tag to build   (default below - pin it per case lab policy)
#   PREFIX          install prefix
set -euo pipefail

LIBEWF_VERSION="${LIBEWF_VERSION:-20240506}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${HERE}/../third_party"
URL="https://github.com/libyal/libewf/releases/download/${LIBEWF_VERSION}/libewf-experimental-${LIBEWF_VERSION}.tar.gz"

case "${MSYSTEM:-}" in
  UCRT64|MINGW64|CLANG64) PREFIX="${PREFIX:-${MINGW_PREFIX}}"; SUDO="" ; EXTRA="--enable-wide-character-type" ;;
  "")                     PREFIX="${PREFIX:-/usr/local}";       SUDO="sudo"; EXTRA="" ;;
  *) echo "Use the MSYS2 UCRT64 shell (current: ${MSYSTEM})" >&2; exit 1 ;;
esac

mkdir -p "${WORK}"
cd "${WORK}"
TARBALL="libewf-experimental-${LIBEWF_VERSION}.tar.gz"
if [ ! -f "${TARBALL}" ]; then
  echo ">> Downloading ${URL}"
  curl -fL --retry 3 -o "${TARBALL}" "${URL}"
fi
echo ">> SHA-256 of ${TARBALL}: $(sha256sum "${TARBALL}" | cut -d' ' -f1)"

SRC_DIR="$(tar -tzf "${TARBALL}" | awk -F/ 'NR==1 {print $1}')"   # awk reads all input: no SIGPIPE
rm -rf "${SRC_DIR}"
tar -xzf "${TARBALL}"
cd "${SRC_DIR}"

echo ">> Configuring libewf ${LIBEWF_VERSION} (prefix ${PREFIX})"
./configure --prefix="${PREFIX}" \
            --enable-shared --disable-static \
            --without-libfuse \
            --disable-python \
            ${EXTRA}

make -j"$(nproc)"
${SUDO} make install
[ -n "${SUDO}" ] && sudo ldconfig || true

echo ">> libewf installed. pkg-config reports: $(pkg-config --modversion libewf || echo 'not found - add ${PREFIX}/lib/pkgconfig to PKG_CONFIG_PATH')"
