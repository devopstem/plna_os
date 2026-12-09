#!/usr/bin/env bash
# PLNA OS — hard CI static gates (Zero Trust / no-bypass).
# Exit non-zero on ANY violation. Intended for GitHub Actions + local pre-push.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

fail() { echo "::error::$1"; echo "FAIL: $1" >&2; exit 1; }
warn() { echo "::warning::$1"; echo "WARN: $1" >&2; }

echo "== PLNA static gates =="

# 1) Secrets / key material must never land in git
if git ls-files -z | tr '\0' '\n' | grep -E '(^|/)\.env($|\.)|(^|/)id_rsa$|(^|/)id_ed25519$|\.pem$|\.p12$|secret\.key$|publisher\.key$' >/dev/null; then
  fail "Private keys or .env files are tracked by git"
fi

# 2) Apps / product examples must not open raw sockets or device nodes
# Brokers live under system/ and are allowed to talk to HW/net.
mapfile -t HITS < <(
  grep -RInE \
    --include='*.cpp' --include='*.c' --include='*.hpp' --include='*.h' \
    -e '\bsocket\s*\(' -e 'AF_INET(6)?' -e '/dev/video' -e '/sys/class/gpio' \
    apps examples 2>/dev/null \
    | grep -vE ':[0-9]+:\s*//' \
    | grep -vE 'test_|PLNA_ALLOW_RAW' \
    || true
)
if ((${#HITS[@]} > 0)); then
  printf '%s\n' "${HITS[@]}"
  fail "App/example code appears to open raw network/device APIs — use brokers"
fi

# 3) Forbidden weak crypto in first-party code
mapfile -t CRYPTO_HITS < <(
  grep -RInE \
    --include='*.cpp' --include='*.hpp' --include='*.c' --include='*.h' \
    -e '\bMD5\b' -e 'EVP_md5' -e 'EVP_sha1\b' -e 'HMAC_SHA1' \
    libs system apps tools 2>/dev/null \
    | grep -vE 'third_party|/tests/|:[0-9]+:\s*//' \
    || true
)
if ((${#CRYPTO_HITS[@]} > 0)); then
  printf '%s\n' "${CRYPTO_HITS[@]}"
  fail "Weak crypto detected (use HMAC-SHA-512 + constant-time compare)"
fi

# 4) Spawn override must not be hard-coded on
mapfile -t SPAWN_HITS < <(
  grep -RInE \
    --include='*.cpp' --include='*.hpp' --include='*.sh' \
    -e 'PLNA_ALLOW_SPAWN_OVERRIDE\s*=\s*1' \
    libs system apps scripts 2>/dev/null \
    | grep -vE 'ci_static_gates|docs/|bootstrap_demo\.sh|scaffold demos' \
    || true
)
if ((${#SPAWN_HITS[@]} > 0)); then
  printf '%s\n' "${SPAWN_HITS[@]}"
  fail "PLNA_ALLOW_SPAWN_OVERRIDE=1 must not be hard-coded outside controlled demos"
fi

# 5) datad SQL guard must stay present (TrimSql + IsSqlAllowed deny-by-default)
if [[ ! -f system/datad/src/sql_guard.hpp ]]; then
  fail "missing system/datad/src/sql_guard.hpp"
fi
if ! grep -q 'IsSqlAllowed' system/datad/src/sql_guard.hpp \
  || ! grep -q 'TrimSql' system/datad/src/sql_guard.hpp; then
  fail "datad sql_guard.hpp missing IsSqlAllowed/TrimSql"
fi
if ! grep -q 'ATTACH' system/datad/src/sql_guard.hpp; then
  fail "datad sql_guard.hpp must ban ATTACH and friends"
fi

# 6) compile_commands required for Sonar / clang tooling after CI configure+build
if [[ ! -f build/compile_commands.json ]]; then
  fail "build/compile_commands.json missing — configure with CMAKE_EXPORT_COMPILE_COMMANDS=ON"
fi

# 7) host-sdk must not depend on absolute /usr|/lib symlinks (breaks portable CI)
BAD_LINKS=0
while IFS= read -r -d '' link; do
  target="$(readlink "$link" || true)"
  case "$target" in
    /usr/*|/lib/*)
      echo "bad symlink: $link -> $target"
      BAD_LINKS=1
      ;;
  esac
done < <(find third_party/host-sdk -type l -print0 2>/dev/null || true)
if [[ "$BAD_LINKS" -ne 0 ]]; then
  fail "third_party/host-sdk contains absolute /usr or /lib symlinks — vendored SONAMEs required"
fi

# 8) Soft: remind about landlock socket isolation
if grep -RInE --include='*.cpp' --include='*.hpp' 'plna-ipc' libs/plna_sandbox system/plna-spawn 2>/dev/null \
  | grep -iE 'allow_path|path_beneath' \
  | grep -v 'plna-app-ipc' >/dev/null; then
  warn "Review landlock paths mentioning plna-ipc (apps must use plna-app-ipc only)"
fi

# 9) Boot selfcheck + spawn gate must stay wired (hard).
#    Net-namespace symbols are warn-only until that sandbox work lands.
if [[ ! -f libs/plna_harden/src/selfcheck.cpp ]] \
  || [[ ! -f libs/plna_harden/include/plna/harden/selfcheck.hpp ]]; then
  fail "missing plna_harden selfcheck sources"
fi
if ! grep -q 'selfcheck=' system/plna-init/src/main.cpp; then
  fail "plna-init must write a selfcheck= boot stamp"
fi
if ! grep -q 'device_mode' system/plna-init/src/main.cpp; then
  fail "plna-init --device must maintain data/system/device_mode"
fi
if ! grep -q 'app_ipc_isolated' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck missing app_ipc_isolated"
fi
if ! grep -q 'boot_contract' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck missing boot_contract"
fi
if ! grep -q 'landlock_create_ruleset' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck missing Landlock ABI probe (landlock_create_ruleset)"
fi
if ! grep -q 'selfcheck=pass' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck must recognize selfcheck=pass"
fi
if ! grep -q 'RequireBoot' system/plna-spawn/src/main.cpp; then
  fail "plna-spawn missing RequireBoot gate"
fi
if ! grep -q 'selfcheck=pass' system/plna-spawn/src/main.cpp; then
  fail "plna-spawn must refuse launch unless selfcheck=pass"
fi
if ! grep -q 'PLNA_REQUIRE_BOOT_OK' system/plna-spawn/src/main.cpp \
  || ! grep -q 'require-boot-ok' system/plna-spawn/src/main.cpp \
  || ! grep -q 'device_mode' system/plna-spawn/src/main.cpp; then
  fail "plna-spawn boot gate must honor PLNA_REQUIRE_BOOT_OK, --require-boot-ok, and device_mode"
fi
# Field Landlock mandatory: every --no-* sandbox strip must go through AllowSandboxDisable.
if ! grep -q 'AllowSandboxDisable' system/plna-spawn/src/main.cpp; then
  fail "plna-spawn must gate --no-* via AllowSandboxDisable (Gilfoyle field rule)"
fi
for flag in no-landlock no-seccomp no-namespaces no-pid-ns no-net-ns; do
  if ! grep -q "AllowSandboxDisable(\"--${flag}\"" system/plna-spawn/src/main.cpp; then
    fail "plna-spawn --${flag} must call AllowSandboxDisable (no ungated bypass)"
  fi
done
if ! grep -q 'field_image' libs/plna_sandbox/include/plna/sandbox/spawn.hpp \
  || ! grep -q 'field_image' libs/plna_sandbox/src/spawn.cpp; then
  fail "SpawnRequest.field_image must deny Landlock-missing continue on field images"
fi
if ! grep -q 'DENIED host exec override (field image)' system/plna-spawn/src/main.cpp; then
  fail "plna-spawn must DENY PLNA_ALLOW_SPAWN_OVERRIDE on field images"
fi
if ! grep -RIqE --include='*.cpp' --include='*.hpp' \
    -e 'CLONE_NEWNET' -e 'enable_net_ns' \
    libs/plna_sandbox system/plna-spawn; then
  warn "CLONE_NEWNET / enable_net_ns not landed yet (net namespace gate still open)"
fi

# 10) ADR-009 immutable root + noexec RW cells
if [[ ! -f docs/ADR-009-immutable-root-and-cells.md ]]; then
  fail "missing docs/ADR-009-immutable-root-and-cells.md"
fi
if ! grep -q 'MS_NOEXEC' libs/plna_sandbox/src/mount.cpp; then
  fail "SetupAppMounts must remount data cells with MS_NOEXEC"
fi
if ! grep -q 'mount_policy.json' system/plna-init/src/main.cpp; then
  fail "plna-init must write data/system/mount_policy.json"
fi
if ! grep -q 'WriteRoManifest' system/plna-init/src/main.cpp; then
  fail "plna-init must write RO attest manifest"
fi
if ! grep -q 'ro_manifest' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck missing ro_manifest gate"
fi
if ! grep -q 'mount_policy' libs/plna_harden/src/selfcheck.cpp; then
  fail "selfcheck missing mount_policy gate"
fi

# 11) ADR-010 offline voice scaffold (brokers + no weight commits)
if [[ ! -f docs/ADR-010-offline-voice-ai.md ]]; then
  fail "missing docs/ADR-010-offline-voice-ai.md"
fi
if [[ ! -f system/aid/src/main.cpp ]] || [[ ! -f system/voiced/src/main.cpp ]]; then
  fail "aid/voiced sources required for offline voice"
fi
if [[ ! -f libs/plna_voice/src/offline_pipeline.cpp ]]; then
  fail "missing libs/plna_voice offline pipeline"
fi
if ! grep -q 'complete_intent' libs/plna_ipc/src/capability.cpp; then
  fail "capability map missing aid complete_intent"
fi
if git ls-files -z | tr '\0' '\n' | grep -E '\.gguf$|ggml-.*\.bin$|/plna/voice/(asr|llm)/' >/dev/null; then
  fail "offline voice weights must not be tracked by git"
fi

# 12) ADR-012 platform catalogs (commands / intents / roles / enroll)
if [[ ! -f docs/ADR-012-platform-command-surface.md ]]; then
  fail "missing docs/ADR-012-platform-command-surface.md"
fi
for f in commands.catalog.json intents.catalog.json device_roles.catalog.json enroll.schema.json products.schema.json; do
  if [[ ! -f "schemas/${f}" ]]; then
    fail "missing schemas/${f} (ADR-012 foundation)"
  fi
done
if [[ ! -f boards/generic-pc-hub/board.json ]]; then
  fail "missing boards/generic-pc-hub/board.json"
fi
if [[ ! -f libs/plna_catalog/src/commands.cpp ]]; then
  fail "missing plna_catalog commands.cpp"
fi
if [[ ! -f system/iotd/src/main.cpp ]]; then
  fail "missing system/iotd (catalogued IoT broker)"
fi
if [[ ! -f tools/plna-enroll/src/main.cpp ]]; then
  fail "missing tools/plna-enroll (mint/verify/apply)"
fi
python3 scripts/validate_platform_catalogs.py || fail "platform catalog validation failed"

echo "OK: all static gates passed"
