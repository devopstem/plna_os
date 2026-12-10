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

echo "==> cargo deny check (advisories / licenses / bans / sources)"
if ! command -v cargo-deny >/dev/null 2>&1; then
  cargo install cargo-deny --locked --version 0.22.3
fi
cargo deny check

echo "==> cargo test --workspace --locked (plna-stored / store-core)"
cargo test --workspace --locked -- --test-threads=1

echo "ci_rust_store OK"
