#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD="${BUILD_DIR:-${ROOT}/build}"
BIN="${BUILD}/apps/club_room/club-room"
CONTENT="$(cd "$(dirname "$0")" && pwd)/content"

if [[ ! -x "${BIN}" ]]; then
  echo "stage_content: missing binary — run: cmake --build \"${BUILD}\" --target club-room" >&2
  exit 1
fi

mkdir -p "${CONTENT}/app/bin"
install -m 0755 "${BIN}" "${CONTENT}/app/bin/club-room"
install -m 0644 "$(dirname "$0")/manifest.json.in" "${CONTENT}/manifest.json.in"
echo "staged ${CONTENT}/app/bin/club-room"
