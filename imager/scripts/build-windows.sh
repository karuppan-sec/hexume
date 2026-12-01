#!/usr/bin/env bash
# Windows build (run in the MSYS2 UCRT64 shell, or via build-windows.ps1).
#   1. installs the toolchain + Qt 6 from the MSYS2 repositories
#   2. builds libewf if it is not installed yet
#   3. builds hexume-imager.exe and collects every DLL it needs into dist/windows
set -euo pipefail

[ "${MSYSTEM:-}" = "UCRT64" ] || { echo "Run this inside the MSYS2 UCRT64 shell." >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/.." && pwd)"
P=mingw-w64-ucrt-x86_64

if [ "${SKIP_DEPS:-0}" != "1" ]; then
  pacman -S --needed --noconfirm \
    ${P}-toolchain ${P}-cmake ${P}-ninja ${P}-pkgconf \
    ${P}-qt6-base ${P}-qt6-tools ${P}-zlib \
    autoconf automake libtool make tar curl
fi

if ! pkg-config --exists libewf; then
  "${HERE}/build-libewf.sh"
fi
if ! pkg-config --exists libfsntfs; then
  "${HERE}/build-libfsntfs.sh"
fi

cmake -S "${ROOT}" -B "${ROOT}/build/windows" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT}/build/windows"

DIST="${ROOT}/dist/windows"
mkdir -p "${DIST}"
# Empty the folder rather than deleting it: an Explorer window or shell
# sitting in dist/windows would otherwise make the build fail.
find "${DIST:?}" -mindepth 1 -delete
cp "${ROOT}/build/windows/hexume-imager.exe" "${DIST}/"
cp "${ROOT}/resources/THIRD-PARTY-NOTICES.txt" "${DIST}/"

# Qt plugins + libraries
DEPLOY="$(command -v windeployqt6 || command -v windeployqt-qt6 || command -v windeployqt || true)"
if [ -n "${DEPLOY}" ]; then
  "${DEPLOY}" --release --no-translations --no-system-d3d-compiler --no-opengl-sw \
              --skip-plugin-types tls,networkinformation "${DIST}/hexume-imager.exe"
fi

# Remaining MinGW / libewf runtime DLLs. Reads PE import tables with objdump
# (ldd would have to start the exe, which needs elevation because of the
# requireAdministrator manifest). Repeats until no new DLL is found.
imports() { objdump -p "$1" 2>/dev/null | awk '/DLL Name:/ {print $3}'; }
changed=1
while [ "${changed}" = 1 ]; do
  changed=0
  for f in "${DIST}"/*.exe "${DIST}"/*.dll "${DIST}"/*/*.dll; do
    [ -f "$f" ] || continue
    for dll in $(imports "$f"); do
      src="${MINGW_PREFIX}/bin/${dll}"
      if [ -f "${src}" ] && [ ! -f "${DIST}/${dll}" ]; then
        cp "${src}" "${DIST}/"
        echo "   + ${dll}"
        changed=1
      fi
    done
  done
done

echo ">> Done: ${DIST}/hexume-imager.exe"
