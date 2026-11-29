#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/build"
KEYS="${ROOT}/keys/dev"
PKG="${ROOT}/build/packages/planogram.plna"
APP="${ROOT}/apps/retail_planogram"

cmake -S "${ROOT}" -B "${BUILD}" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build "${BUILD}" --target planogram

BUILD_DIR="${BUILD}" "${APP}/stage_content.sh"

mkdir -p "${KEYS}"
if [[ ! -f "${KEYS}/publisher.priv" ]]; then
  "${BUILD}/tools/mkplna/mkplna" gen-keys --out "${KEYS}"
fi

rm -rf "${PKG}"
"${BUILD}/tools/mkplna/mkplna" build \
  --content "${APP}/content" \
  --manifest "${APP}/manifest.json.in" \
  --privkey "${KEYS}/publisher.priv" \
  --out "${PKG}"

echo "package: ${PKG}"
file "${PKG}/content.sqfs" || true