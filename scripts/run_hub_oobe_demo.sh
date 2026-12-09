#!/usr/bin/env bash
# Launch Hub PC UI for manual testing.
# Usage:
#   scripts/run_hub_oobe_demo.sh           # fresh blank → Hub OOBE
#   scripts/run_hub_oobe_demo.sh --home    # claimed Hub home (clock + dock)
#   scripts/run_hub_oobe_demo.sh --keep    # reuse demo root (with OOBE path)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${PLNA_BUILD:-$ROOT/build}"
DEMO_ROOT="${PLNA_HUB_OOBE_ROOT:-$ROOT/.cache/hub-oobe-demo}"
KEEP=0
HOME_MODE=0
for a in "$@"; do
  case "$a" in
    --keep) KEEP=1 ;;
    --home) HOME_MODE=1 ;;
    -h|--help)
      echo "Usage: $0 [--home|--keep]"
      exit 0
      ;;
  esac
done

if [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
  echo "DENIED: WAYLAND_DISPLAY not set — need a Wayland session" >&2
  exit 2
fi

SHELL_BIN="$BUILD/system/plna-shell/plna-shell"
NETD_BIN="$BUILD/system/netd/netd"
if [[ ! -x "$SHELL_BIN" ]]; then
  echo "== build plna-shell =="
  ninja -C "$BUILD" plna-shell
fi
if [[ ! -x "$NETD_BIN" ]]; then
  ninja -C "$BUILD" netd || true
fi

pkill -f "$SHELL_BIN --wayland --root $DEMO_ROOT" 2>/dev/null || true
pkill -f "$NETD_BIN serve --root $DEMO_ROOT" 2>/dev/null || true
sleep 0.2

if [[ "$KEEP" -eq 0 && "$HOME_MODE" -eq 0 ]]; then
  rm -rf "$DEMO_ROOT"
fi
mkdir -p "$DEMO_ROOT"/{data/system,etc/plna,run/plna-ipc,run/plna-app-ipc,plna/themes}

cat >"$DEMO_ROOT/etc/plna/board.json" <<'EOF'
{"board":"generic-pc-hub","profile":"site.hub"}
EOF
# Themes must exist under sysroot or Settings Save → DENIED: unknown theme.
if [[ -d "$ROOT/system/themes" ]]; then
  cp -a "$ROOT/system/themes/"*.json "$DEMO_ROOT/plna/themes/" 2>/dev/null || true
fi

if [[ "$HOME_MODE" -eq 0 ]]; then
  rm -f "$DEMO_ROOT/data/system/enroll.json" \
        "$DEMO_ROOT/data/system/kiosk.json" \
        "$DEMO_ROOT/data/system/owner_pin.json" 2>/dev/null || true
fi

if [[ -x "$NETD_BIN" ]]; then
  "$NETD_BIN" serve --root "$DEMO_ROOT" >/tmp/plna-hub-oobe-netd.log 2>&1 &
  echo "netd pid $!  log /tmp/plna-hub-oobe-netd.log"
  sleep 0.3
fi

echo "Hub demo root: $DEMO_ROOT"
if [[ "$HOME_MODE" -eq 1 ]]; then
  echo "Launching Hub HOME (seed claim if needed; PLNA_DEMO=1)"
  echo "Lock / F2 password: PlnaHub1!"
  echo "Note: nested Wayland on (Landlock apps → run/plna-app-ipc only)"
  export PLNA_DEMO=1
  # Nested compositor required for Store/dock app spawn (plna-app-ipc).
  exec "$SHELL_BIN" --wayland --root "$DEMO_ROOT" --seed-hub-home
fi

echo "Launching Hub OOBE"
echo "UI tip: password example  PlnaHub1!"
# Demo sysroot has no factory seed-packages; allow empty seed so claim
# after password confirm does not bounce back as a fake password error.
export PLNA_ALLOW_EMPTY_HUB_SEED=1
exec "$SHELL_BIN" --wayland --root "$DEMO_ROOT" --no-nested
