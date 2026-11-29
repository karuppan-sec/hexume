#!/usr/bin/env bash
# Builds libfsntfs (raw NTFS reading of locked files for logical / artifact collection).
# Pin the release per lab policy:  LIBFSNTFS_VERSION=20260827
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${HERE}/build-libyal.sh" libfsntfs "${LIBFSNTFS_VERSION:-20260827}"
