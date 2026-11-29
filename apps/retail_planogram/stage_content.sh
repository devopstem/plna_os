#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD="${BUILD_DIR:-${ROOT}/build}"
BIN="${BUILD}/apps/retail_planogram/planogram"
CONTENT="$(cd "$(dirname "$0")" && pwd)/content"

if [[ ! -x "${BIN}" ]]; then
  echo "stage_content: missing binary — run: cmake --build \"${BUILD}\" --target planogram" >&2
  exit 1
fi

mkdir -p "${CONTENT}/app/bin"
install -m 0755 "${BIN}" "${CONTENT}/app/bin/planogram"
echo "staged ${CONTENT}/app/bin/planogram"