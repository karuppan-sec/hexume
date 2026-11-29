#!/usr/bin/env bash
# Builds libewf (E01 support). Pin the release per lab policy:  LIBEWF_VERSION=20240506
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${HERE}/build-libyal.sh" libewf "${LIBEWF_VERSION:-20240506}"
