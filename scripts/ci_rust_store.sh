#!/usr/bin/env bash
# PLNA OS — CI gate for Rust Store workspace (ADR-013). Fail closed.
# Security by devopstem.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}/rust"

if ! command -v cargo >/dev/null 2>&1; then
  echo "DENIED: cargo missing (install Rust toolchain for Store CI)" >&2
  exit 1
fi

echo "==> rustfmt --check (Google/Apple-grade: no style drift)"
cargo fmt --all -- --check

echo "==> clippy -D warnings (fail closed)"
cargo clippy --workspace --locked --all-targets -- -D warnings

echo "==> cargo deny check (advisories / licenses / bans / sources)"
# Pin to a release that builds on CI rustc 1.88 (dtolnay/rust-toolchain@1.88.0).
# cargo-deny >=0.22 needs rustc 1.95+.
DENY_VER="0.20.2"
NEED_INSTALL=1
if command -v cargo-deny >/dev/null 2>&1; then
  HAVE_VER="$(cargo deny --version 2>/dev/null | awk '{print $2}')"
  if [[ "${HAVE_VER}" == "${DENY_VER}" ]]; then
    NEED_INSTALL=0
  fi
fi
if [[ "${NEED_INSTALL}" -eq 1 ]]; then
  cargo install cargo-deny --locked --version "${DENY_VER}" --force
fi
cargo deny check

echo "==> cargo test --workspace --locked (plna-stored / store-core)"
cargo test --workspace --locked -- --test-threads=1

echo "ci_rust_store OK"
