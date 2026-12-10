#!/usr/bin/env bash
# PLNA OS — mandatory C/C++ style gate (Google-based clang-format).
# Fail closed: any drift from .clang-format fails CI.
# Security by devopstem.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

MODE="check"
if [[ "${1:-}" == "--fix" ]]; then
  MODE="fix"
elif [[ "${1:-}" == "--check" || -z "${1:-}" ]]; then
  MODE="check"
else
  echo "usage: $0 [--check|--fix]" >&2
  exit 2
fi

if ! command -v clang-format >/dev/null 2>&1; then
  echo "DENIED: clang-format missing (apt install clang-format, or pipx install clang-format)" >&2
  exit 1
fi

mapfile -t FILES < <(
  find libs system apps tools tests \
    \( -name third_party -o -name nlohmann -o -name qrcodegen -o -name generated \) -prune -o \
    -type f \( -name '*.cpp' -o -name '*.cxx' -o -name '*.cc' -o -name '*.c' \
               -o -name '*.hpp' -o -name '*.hxx' -o -name '*.h' -o -name '*.ipp' \) -print \
    | LC_ALL=C sort
)

if ((${#FILES[@]} == 0)); then
  echo "DENIED: no first-party C/C++ sources found" >&2
  exit 1
fi

echo "==> clang-format (${MODE}) on ${#FILES[@]} files ($(clang-format --version | head -1))"

if [[ "${MODE}" == "fix" ]]; then
  clang-format -i "${FILES[@]}"
  echo "ci_style: reformatted ${#FILES[@]} files"
  exit 0
fi

# -Werror: nonzero exit if any file would change
clang-format --dry-run -Werror "${FILES[@]}"
echo "ci_style OK"
