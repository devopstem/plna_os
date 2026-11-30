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

echo "OK: all static gates passed"
