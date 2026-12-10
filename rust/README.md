# PLNA Store (Rust) — ADR-013

**PLNA OS v0.20.0** — Security by **devopstem**. Unified `.plna` format; Hub vs Terminal **modes**. See also root [SECURITY.md](../SECURITY.md) and [system requirements](../docs/SYSTEM-REQUIREMENTS.md) (Hub PC **4 GB / 64 GB** min).

Supply-chain gate: [`deny.toml`](deny.toml) — `cargo deny check` (wired in `scripts/ci_rust_store.sh`).

CI: `bash scripts/ci_rust_store.sh` (toolchain pin `rust-toolchain.toml` **1.88.0**).

```
cargo test --workspace --locked
cargo build -p plna-stored
./target/debug/plna-stored --mode hub --root /tmp/plna-sys
./target/debug/plna-stored --mode terminal --root /tmp/plna-sys \
  --hub-id neon --hub-ipv4 192.168.1.10 --hub-port 8743
```

- Terminal builds use `plna-net` feature `terminal_hub_only` (no Internet client). Fetch goes through netd `http_get_hub` on `{root}/run/plna-ipc/netd.sock`.
- Hub mode defaults to **`127.0.0.1`** (fail closed). Pass `--listen-addr 0.0.0.0` only when intentionally exposing LAN. Port via `--listen-port` / `--hub-port` (default 8743). Serves `GET /v1/catalog`, `GET /v1/catalog.sig`, and `GET /v1/pkgs/{id}/{version}/bundle` (PLNA1 framing) over TLS.
- Broker socket: `{root}/run/plna-ipc/stored.sock`. Default IPC secret `plna-dev-secret` is **DENIED** unless `PLNA_DEMO=1` or `PLNA_IPC_SECRET` is set (matches C++ brokers / ipcd).
- Multi-step Store gates (layout→…→integrity) before ingest/install; `verify_local` is jailed under hub pkgs / seed / staging.
- Install TCB remains C++ `packaged`.
- No telemetry.
