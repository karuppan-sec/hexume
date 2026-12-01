#!/usr/bin/env bash
# Linux build: installs dependencies (Debian/Ubuntu, Fedora or Arch), builds
# libewf from the pinned release if needed, then builds hexume-imager.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/.." && pwd)"

if [ "${SKIP_DEPS:-0}" != "1" ]; then
  if command -v apt-get >/dev/null; then
    sudo apt-get update
    sudo apt-get install -y build-essential cmake ninja-build pkg-config qt6-base-dev \
      zlib1g-dev autoconf automake libtool curl
  elif command -v dnf >/dev/null; then
    sudo dnf install -y gcc-c++ cmake ninja-build pkgconf-pkg-config qt6-qtbase-devel \
      zlib-devel autoconf automake libtool curl
  elif command -v pacman >/dev/null; then
    sudo pacman -S --needed --noconfirm base-devel cmake ninja pkgconf qt6-base zlib curl
  else
    echo "Unknown distribution - install Qt 6 (base), CMake, Ninja, zlib and autotools manually." >&2
  fi
fi

export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:/usr/local/lib64/pkgconfig:${PKG_CONFIG_PATH:-}"
if ! pkg-config --exists libewf; then
  "${HERE}/build-libewf.sh"
fi
if ! pkg-config --exists libfsntfs; then
  "${HERE}/build-libfsntfs.sh"
fi

cmake -S "${ROOT}" -B "${ROOT}/build/linux" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT}/build/linux"
echo ">> Done: ${ROOT}/build/linux/hexume-imager   (run with: sudo -E ${ROOT}/build/linux/hexume-imager)"
