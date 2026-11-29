#!/usr/bin/env bash
# Builds a libyal library (libewf, libfsntfs, ...) from its official release tarball.
#
#   build-libyal.sh <name> <release-tag>        e.g.  build-libyal.sh libfsntfs 20260827
#
#   Windows : run inside the MSYS2 "UCRT64" shell   -> installs into /ucrt64
#   Linux   : run as a normal user                  -> installs into /usr/local (sudo for install)
#
# Environment overrides:  PREFIX  install prefix
set -euo pipefail

NAME="${1:?library name, e.g. libewf}"
VERSION="${2:?release tag, e.g. 20240506}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${HERE}/../third_party"
TARBALL="${NAME}-experimental-${VERSION}.tar.gz"
URL="https://github.com/libyal/${NAME}/releases/download/${VERSION}/${TARBALL}"

case "${MSYSTEM:-}" in
  UCRT64|MINGW64|CLANG64) PREFIX="${PREFIX:-${MINGW_PREFIX}}"; SUDO="" ; EXTRA="--enable-wide-character-type" ;;
  "")                     PREFIX="${PREFIX:-/usr/local}";       SUDO="sudo"; EXTRA="" ;;
  *) echo "Use the MSYS2 UCRT64 shell (current: ${MSYSTEM})" >&2; exit 1 ;;
esac

mkdir -p "${WORK}"
cd "${WORK}"
if [ ! -f "${TARBALL}" ]; then
  echo ">> Downloading ${URL}"
  curl -fL --retry 3 -o "${TARBALL}" "${URL}"
fi
echo ">> SHA-256 of ${TARBALL}: $(sha256sum "${TARBALL}" | cut -d' ' -f1)"

SRC_DIR="$(tar -tzf "${TARBALL}" | awk -F/ 'NR==1 {print $1}')"   # awk reads all input: no SIGPIPE
rm -rf "${SRC_DIR}"
tar -xzf "${TARBALL}"
cd "${SRC_DIR}"

# Patch libcfile (bundled in every libyal library): on Windows Vista+ it takes a raw device's block size
# from FILE_ALIGNMENT_INFO, which is a buffer-alignment mask, so unaligned reads from \\.\C: fail.
# Inserted right after that assignment, inside the WINVER >= 0x0600 branch.
PATCH="${HERE}/patches/libcfile-device-sector-size.inc"
for f in */libcfile_file.c; do
  [ -f "$f" ] || continue
  if grep -q "DFIR-Suite patch" "$f"; then continue; fi
  awk -v inc="${PATCH}" '
    { print }
    armed && /^\t}$/ { while ((getline line < inc) > 0) print line; close(inc); armed = 0; done = 1 }
    /bytes_per_sector = \(size_t\) file_alignment_information\.AlignmentRequirement;/ { armed = 1 }
    END { if (!done) exit 3 }' "$f" > "$f.patched" || { echo "libcfile patch did not apply to $f" >&2; exit 1; }
  mv "$f.patched" "$f"
  echo ">> Patched $f (raw device sector size)"
done

echo ">> Configuring ${NAME} ${VERSION} (prefix ${PREFIX})"
./configure --prefix="${PREFIX}" \
            --enable-shared --disable-static \
            --without-libfuse \
            --disable-python \
            ${EXTRA}

make -j"$(nproc)"
${SUDO} make install
[ -n "${SUDO}" ] && sudo ldconfig || true

echo ">> ${NAME} installed. pkg-config reports: $(pkg-config --modversion "${NAME}" || echo "not found - add ${PREFIX}/lib/pkgconfig to PKG_CONFIG_PATH")"
