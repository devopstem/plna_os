#!/usr/bin/env bash
# Drop third_party / generated TUs from compile_commands.json for SonarCloud.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IN="${1:-${ROOT}/build/compile_commands.json}"
OUT="${2:-${ROOT}/build/compile_commands.sonar.json}"

if [[ ! -f "$IN" ]]; then
  echo "::error::missing $IN"
  exit 1
fi

python3 - "$IN" "$OUT" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
rows = json.load(open(src, encoding="utf-8"))
skip_parts = (
    "/third_party/",
    "\\third_party\\",
    "/generated/",
    "\\generated\\",
    "/nlohmann/",
    "\\nlohmann\\",
    "/qrcodegen/",
    "\\qrcodegen\\",
)
skip_names = (
    "json.hpp",
    "qrcodegen.cpp",
    "qrcodegen.hpp",
    "sqlite3.c",
    "sqlite3.h",
)
kept = []
for row in rows:
    f = (row.get("file") or "").replace("\\", "/")
    if any(p in f for p in skip_parts):
        continue
    base = f.rsplit("/", 1)[-1]
    if base in skip_names:
        continue
    kept.append(row)
json.dump(kept, open(dst, "w", encoding="utf-8"), indent=2)
print(f"compile_commands.sonar.json: {len(kept)}/{len(rows)} entries (dropped third_party/generated/vendor)")
PY
