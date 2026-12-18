# Security Policy

**Security by [devopstem](https://github.com/devopstem).**  
PLNA OS is a hardened Zero Trust userspace for retail / smart home / Game Club — not a general desktop. Prefer **fail closed** over fail open.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.22.x  | Yes — current scaffold line |
| 0.21.x  | Security fixes only |
| 0.20.x  | Security fixes only |
| 0.19.x  | Security fixes only |
| < 0.19  | No — upgrade |

Host scaffold builds are not production device images. Treat anything before a signed factory/BSP release as **developer / demo** surface.

## Reporting a vulnerability

Email or open a **private** security advisory on the GitHub repo (`devopstem/plna_os`) if available.

Please include:

- Affected version / commit
- Component (`ipcd`, broker, `plna-spawn`, Store, Hub claim, …)
- Repro steps and impact (local same-UID vs remote)
- Whether you believe a demo flag (`PLNA_DEMO`, `PLNA_ALLOW_*`) is required

We aim to acknowledge within **7 days**. Do **not** file public issues for exploitable IPC / sandbox bypasses.

Fixes only — do not attach exploit PoCs to public trackers.

## Non-negotiable model (summary)

Full rules: [`.cursor/rules/plna-zero-trust-ci.mdc`](.cursor/rules/plna-zero-trust-ci.mdc), [ADR-008](docs/ADR-008-hard-core-security.md), [CI gates](docs/CI-CD-QUALITY-GATES.md).

1. **Apps never own raw HW/net** — no `socket`/`connect`/`bind` to the Internet, no `/dev/video*`, GPIO sysfs, MQTT TCP from `apps/`. Only mediated brokers via Zero Trust IPC.
2. **Capability tokens** — HMAC-SHA-512 (or stronger); constant-time compare; no unsigned JSON claims.
3. **ipcd** — every method maps to a permission; audience must match; no silent allow stubs.
4. **Brokers** — accept only allowlisted peers (`ipcd` / `plna-shell`) via `AcceptBrokerPeer`, plus gateway HMAC. Scaffold secret `plna-dev-secret` is **DENIED** unless `PLNA_DEMO=1` or `PLNA_IPC_SECRET` is set.
5. **Landlock** — apps get `run/plna-app-ipc` only; `filesystem_rules` under platform cells (`run/plna-ipc`, `data/system`, `data/hub/keys`, `data/hub-store`) are rejected; `--no-landlock` / `--no-seccomp` / `--no-namespaces` / `--no-pid-ns` / `--no-net-ns` and Landlock-unavailable hosts require `PLNA_DEMO=1`. **Field images** (`device_mode` / `--require-boot-ok` / `PLNA_REQUIRE_BOOT_OK`): sandbox strips and spawn-override are **DENIED** even with `PLNA_DEMO=1`; missing Landlock → exit 125.
6. **Secrets** — never commit `keys/`, `.env`, private `.pem`, publisher private keys, or voice weight blobs (`*.gguf`, …).
7. **Demo overrides** (`PLNA_DEMO`, `PLNA_ALLOW_SPAWN_OVERRIDE`, `PLNA_ALLOW_BROKER_DIRECT`, `--seed-hub-home`, …) are **never** default-on in production paths.
8. **Owner recovery** — Shamir **3-of-5** shares (not TOTP). Disk keeps HMAC of the master only; any 3 distinct shares may reset owner PIN; success burns the set and remints. Custody: [docs/RECOVERY-SHARES-CUSTODY.md](docs/RECOVERY-SHARES-CUSTODY.md).

## Honest scaffold limits (do not overclaim)

Documented so operators are not misled:

- Hub Store TLS defaults to **loopback**; LAN bind is opt-in (`--listen-addr`).
- `wifi_connect_trusted` is mediated via `netd` → `nmcli` (fork/exec, trusted SSID allowlist; **PSK only from profile**, never from caller body; list IPC redacts `psk`). Without NetworkManager: **DENIED** unless `PLNA_DEMO=1` (stub-demo). Scan remains `nmcli` list.
- `powerd` methods: `status` / `battery` / `set_saver` / `hints` only — **no reboot/shutdown API**.
- `updated` / `mkimage` factory+OTA paths are **host stubs** until a BSP exists.
- TPM **trust_level** is explicit: `HW-ROOT` only when tpm2-tss seal works against `/dev/tpm*`; otherwise `DEGRADED` (node without usable seal) or `NO-HW-ROOT` (software stub). Never treat stub AES as a hardware quote.
- Hub **Fleet** (dashboard) is TOFU bindings + signed **device_pub CRL** (`enroll.revoke` / `--revoke`) — **not** live fleet telemetry. Offline stolen terminals stay compromised until the next Hub contact. Lost-**Hub** Step 1 (`site_enroll_epoch` bump / mint embed / terminal watermark) invalidates *old* mints after a trusted operator bump. Step 2 (`enroll.rotate_hub_keys` + LAN `hub_rotate` format 2 / new `enroll.hub.pub`) retires `site-hub.seed` under Shamir recovery custody with **recovery_sig** (thief with seed alone cannot forge the announce). Announce is written only after new keys commit. HW-ROOT loads seed via TPM unseal only and shreds plaintext after seal. Remint after rotate; offline residual until next Hub contact ([docs/CHECKLIST-ENDURING.md](docs/CHECKLIST-ENDURING.md), [ADR-014](docs/ADR-014-revoke-epoch-trust.md)).
- CodeQL workflow success means analysis **ran**; severity gating is via GitHub code-scanning / branch protection (see CI docs).
- Hub enroll mint is **mediated**: `hub_dashboard` calls `ipcd` → `securityd` `enroll.mint` (`plna.permission.ENROLL_MINT`). Apps never open `site-hub.seed` (mint prefers TPM-unsealed seed when sealed). Mint TTL defaults to **300s** (cap 900). Hub-minted terminal profiles require a one-time `nonce`; `enroll.consume` burns it on the Hub. If the Hub is unreachable at apply, the terminal writes `enroll.nonce.lock` locally — **residual multi-device replay risk until online consume**. Terminal apply also generates a local Ed25519 device key (TOFU) and may bind `device_pub` on Hub consume.
- `.plna` **anti-rollback**: signed `min_security_epoch` vs per-package watermark in `data/system/security_epoch.json` — downgrade DENIED even if the old package still verifies.
- Device revoke / epoch / trust_level: [ADR-014](docs/ADR-014-revoke-epoch-trust.md). Revoke CRL is Ed25519-verified under `site-hub.pub` (unsigned/corrupt list fail closed). Enroll mint/consume/revoke ignore client `now` (server wall clock only). Seed bytes scrubbed after sign; TOFU keys persist only after nonce consume/lock.
- Rust Store: `rust/deny.toml` + `cargo deny check` in `scripts/ci_rust_store.sh`.
- Hardware **min / recommended** figures are product targets — see [docs/SYSTEM-REQUIREMENTS.md](docs/SYSTEM-REQUIREMENTS.md); do not claim a shipping ROM until BSP flash is real.

## Security-related tests / CI

- Unit tests under `tests/` keep asserts live even for `RelWithDebInfo` (`-UNDEBUG` in `tests/CMakeLists.txt`).
- `scripts/ci_static_gates.sh` + Rust Store (`scripts/ci_rust_store.sh`) + SonarCloud Quality Gate (`sonar.qualitygate.wait=true`) + gitleaks are part of the TCB review surface.

## Attribution

Keep **“Security by devopstem”** in user-facing and security documentation. Do not rebrand the security model to third-party OEMs without an explicit request.
