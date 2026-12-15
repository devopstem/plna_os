#!/usr/bin/env bash
# PLNA Hub store bring-up (ADR-013). Security by devopstem.
# Starts plna-stored --mode hub. Default bind is loopback (fail closed).
# For LAN field path: export PLNA_HUB_LISTEN_ADDR=<site-lan-ipv4> (never 0.0.0.0
# unless you intentionally expose the catalog on all interfaces).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${PLNA_BUILD:-$ROOT/build}"
SYSROOT="${PLNA_SYSROOT:-$ROOT/sysroot}"
HUB_STORE="${PLNA_HUB_STORE:-$SYSROOT/data/hub-store}"
PORT="${PLNA_HUB_PORT:-8743}"
LISTEN="${PLNA_HUB_LISTEN_ADDR:-127.0.0.1}"
STORED="$BUILD/rust/release/plna-stored"
if [[ ! -x "$STORED" ]]; then
  STORED="$BUILD/plna-stored"
fi
if [[ ! -x "$STORED" ]]; then
  echo "DENIED: plna-stored binary missing (build rust plna-stored first)" >&2
  exit 1
fi

mkdir -p "$HUB_STORE/pkgs" "$HUB_STORE/tls" "$HUB_STORE/publishers" "$SYSROOT/run/plna-ipc"

EXTRA=()
if [[ -n "${PLNA_HUB_IPV4:-}" ]]; then
  EXTRA+=(--hub-ipv4 "$PLNA_HUB_IPV4")
fi

echo "plna-stored hub mode store=$HUB_STORE listen=${LISTEN}:${PORT}"
exec "$STORED" --mode hub \
  --root "$SYSROOT" \
  --hub-store "$HUB_STORE" \
  --hub-port "$PORT" \
  --listen-addr "$LISTEN" \
  "${EXTRA[@]}"
