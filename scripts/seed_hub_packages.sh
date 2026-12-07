#!/usr/bin/env bash
# Build Hub claim seed .plna directories for the three product apps.
# Security by devopstem. Private publisher key stays under keys/ (gitignored).
# Output is directories, not zip blobs:
#   com.plna.hub.dashboard-0.1.0.plna
#   com.plna.club.room-0.1.0.plna
#   com.plna.retail.planogram-0.1.0.plna
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-${ROOT}/build}"
OUT="${PLNA_SEED_OUT:-${ROOT}/build/seed-packages}"
KEYS="${PLNA_PUBLISHER_KEYS:-${ROOT}/keys/devopstem}"
MKPLNA="${PLNA_MKPLNA_BIN:-${BUILD}/tools/mkplna/mkplna}"
SYSROOT="${PLNA_SYSROOT:-}"

if [[ ! -f "${BUILD}/CMakeCache.txt" ]]; then
  cmake -S "${ROOT}" -B "${BUILD}" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
fi
cmake --build "${BUILD}" --target hub-dashboard club-room planogram mkplna

if [[ ! -x "${MKPLNA}" ]]; then
  echo "seed_hub_packages: mkplna missing (${MKPLNA})" >&2
  exit 1
fi

mkdir -p "${KEYS}"
if [[ ! -f "${KEYS}/publisher.priv" || ! -f "${KEYS}/publisher.pub" ]]; then
  "${MKPLNA}" gen-keys --out "${KEYS}"
fi
if [[ ! -f "${KEYS}/publisher.priv" || ! -f "${KEYS}/publisher.pub" ]]; then
  echo "DENIED: publisher keypair missing" >&2
  exit 1
fi

pack_one() {
  local app_dir="$1"
  local id="$2"
  local ver="$3"
  local manifest="${ROOT}/${app_dir}/manifest.json.in"
  grep -q "\"package\": \"${id}\"" "${manifest}"
  grep -q "\"version\": \"${ver}\"" "${manifest}"
  grep -q "\"publisher\": \"devopstem\"" "${manifest}"
  BUILD_DIR="${BUILD}" "${ROOT}/${app_dir}/stage_content.sh"
  local dest="${OUT}/${id}-${ver}.plna"
  rm -rf "${dest}"
  "${MKPLNA}" build \
    --content "${ROOT}/${app_dir}/content" \
    --manifest "${manifest}" \
    --privkey "${KEYS}/publisher.priv" \
    --out "${dest}"
  [[ -f "${dest}/manifest.json" ]]
  [[ -f "${dest}/manifest.json.sig" ]]
  [[ -f "${dest}/content.sqfs" ]]
  [[ -f "${dest}/content.sqfs.sig" ]]
}

rm -rf "${OUT}"
mkdir -p "${OUT}"
pack_one "apps/hub_dashboard" "com.plna.hub.dashboard" "0.1.0"
pack_one "apps/club_room" "com.plna.club.room" "0.1.0"
pack_one "apps/retail_planogram" "com.plna.retail.planogram" "0.1.0"
install -m 0644 "${KEYS}/publisher.pub" "${OUT}/devopstem.pub"

if [[ -n "${SYSROOT}" ]]; then
  if [[ -e "${SYSROOT}/plna/keys/publishers/devopstem.priv" ||
        -e "${SYSROOT}/plna/keys/publisher.priv" ]]; then
    echo "DENIED: publisher private key must not live on the sysroot" >&2
    exit 1
  fi
  rm -rf "${SYSROOT}/plna/seed-packages"
  mkdir -p "${SYSROOT}/plna/seed-packages" \
    "${SYSROOT}/plna/keys/publishers"
  for d in "${OUT}"/*.plna; do
    cp -a "${d}" "${SYSROOT}/plna/seed-packages/"
  done
  install -m 0644 "${KEYS}/publisher.pub" \
    "${SYSROOT}/plna/keys/publishers/devopstem.pub"
  if compgen -G "${SYSROOT}/plna/seed-packages/*.priv" > /dev/null ||
     compgen -G "${SYSROOT}/plna/keys/publishers/*.priv" > /dev/null; then
    echo "DENIED: refused to leave a private key on the sysroot" >&2
    exit 1
  fi
fi

echo "seed packages: ${OUT}"
echo "publisher pub: ${OUT}/devopstem.pub"
echo "private key stays in ${KEYS} (not copied into the seed dir)"
