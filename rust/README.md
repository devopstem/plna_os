# PLNA Store (Rust) — ADR-013

Security by **devopstem**. Unified `.plna` format; Hub vs Terminal **modes**.

```
cargo test --workspace
cargo build -p plna-stored
./target/debug/plna-stored --mode hub --root /tmp/plna-sys
./target/debug/plna-stored --mode terminal --root /tmp/plna-sys \
  --hub-id neon --hub-ipv4 192.168.1.10 --hub-port 8743
```

- Terminal builds use `plna-net` feature `terminal_hub_only` (no Internet client). Fetch goes through netd `http_get_hub` on `{root}/run/plna-ipc/netd.sock`.
- Hub mode binds `0.0.0.0:8743` (`--listen-port` or `--hub-port`) and serves `GET /v1/catalog`, `GET /v1/catalog.sig`, and `GET /v1/pkgs/{id}/{version}/bundle` (PLNA1 framing).
- Install TCB remains C++ `packaged`.
- No telemetry.
