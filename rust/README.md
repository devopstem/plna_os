# PLNA Store (Rust) — ADR-013

**PLNA OS v0.19.1** — Security by **devopstem**. Unified `.plna` format; Hub vs Terminal **modes**. See also root [SECURITY.md](../SECURITY.md).

```
cargo test --workspace
cargo build -p plna-stored
./target/debug/plna-stored --mode hub --root /tmp/plna-sys
./target/debug/plna-stored --mode terminal --root /tmp/plna-sys \
  --hub-id neon --hub-ipv4 192.168.1.10 --hub-port 8743
```

- Terminal builds use `plna-net` feature `terminal_hub_only` (no Internet client). Fetch goes through netd `http_get_hub` on `{root}/run/plna-ipc/netd.sock`.
- Hub mode defaults to **`127.0.0.1`** (fail closed). Pass `--listen-addr 0.0.0.0` only when intentionally exposing LAN. Port via `--listen-port` / `--hub-port` (default 8743). Serves `GET /v1/catalog`, `GET /v1/catalog.sig`, and `GET /v1/pkgs/{id}/{version}/bundle` (PLNA1 framing) over TLS.
- Broker socket: `{root}/run/plna-ipc/stored.sock`. Default IPC secret `plna-dev-secret` is **DENIED** unless `PLNA_DEMO=1` or `PLNA_IPC_SECRET` is set (matches C++ brokers / ipcd).
- Install TCB remains C++ `packaged`.
- No telemetry.
