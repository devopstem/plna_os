# PLNA OS

**v0.18.0** — Security by **devopstem**.  
Specialized Zero Trust OS for **retail**, **smart home**, **Game Club**, self-checkout, and related kiosks — **not** a general Linux desktop.

[![CI](https://github.com/devopstem/plna_os/actions/workflows/ci.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/ci.yml)
[![CodeQL](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=devopstem_plna_os&metric=alert_status)](https://sonarcloud.io/dashboard?id=devopstem_plna_os)

**License:** [GNU GPL v3](LICENSE) — © 2026 **devopstem**. Keep “Security by **devopstem**” in user-facing and security docs. Third-party components stay under their own licenses.

---

## What this is

One userspace platform, many device roles:

| Piece | Role |
|-------|------|
| Blank image | Device knows nothing until QR / enroll from the site hub |
| Hub (PC / mini-PC) | Dashboard, mint enroll, local `.plna` store (TLS on LAN) |
| Terminals | Language → trusted Wi‑Fi → enroll → owner PIN → kiosk apps |
| Brokers | Apps never own Wi‑Fi, camera, mic, GPIO, MQTT raw |

Apps are signed `.plna` packages only. IPC is Zero Trust: capability tokens (HMAC-SHA-512+), audience checks, Landlock, fail closed.

---

## Architecture docs

| ADR | Topic |
|-----|--------|
| [ADR-001](docs/ADR-001-plna-os-architecture.md) | System architecture |
| [ADR-003](docs/ADR-003-verified-boot-ab-images.md) | Factory zip / `.plnaimg` OTA / A/B flash |
| [ADR-004](docs/ADR-004-ui-stack-glass-wayland.md) | UI: C++ System UI + apps on Wayland |
| [ADR-007](docs/ADR-007-ecosystem-capabilities.md) | Capabilities → brokers & permissions |
| [ADR-008](docs/ADR-008-hard-core-security.md) | Hard core TCB — **no asm cosplay** |
| [ADR-009](docs/ADR-009-immutable-root-and-cells.md) | RO system + RW cells (`noexec`) |
| [ADR-010](docs/ADR-010-offline-voice-ai.md) | Offline Daemon: Whisper + GGUF + Piper |
| [ADR-011](docs/ADR-011-hub-enroll-blank-device.md) | Hub + blank device + QR enroll |
| [ADR-012](docs/ADR-012-platform-command-surface.md) | `plna.cmd.*` / intents / roles |
| [ADR-013](docs/ADR-013-plna-store.md) | PLNA Store — Hub / Terminal, TLS, `.plna` |
| [CI/CD gates](docs/CI-CD-QUALITY-GATES.md) | CI + SonarCloud AI Code Assurance + CodeQL |

**Installers:** phone/panel → `plna-factory-*.zip` (fastboot A/B); hub → `boards/generic-pc-hub`.  
**UI:** System UI = C++ (`plna-shell`); product apps = native / Kotlin on brokered IPC.

```bash
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist
./tools/mkimage/mkimage ota --board boards/generic-phone --out dist
```

---

## v0.18.0 highlights

- **GPL-3.0** — project license (was proprietary source-available)
- **ADR-013 PLNA Store** — Rust `plna-stored` Hub/Terminal; LAN TLS; Terminal fetch via `netd` `http_get_hub` (pin or `hub.tls.crt`)
- **OOBE** — blank device: lang → trusted Wi‑Fi (`wifi_connect_trusted`) → enroll → owner PIN; Wayland seat + TTY / `--oobe-apply`
- **camerad `decode_qr`** — mediated QR; OOBE can consume `data/system/oobe_qr.png`
- **Hub dashboard** — `apps/hub_dashboard` mint/list enroll via `plna-enroll` (no app sockets)
- Owner PIN (HMAC-SHA-512 + salt), recovery schema, enroll hub TLS install on apply

### Earlier (0.17)

ADR-011/012 enroll + command surface; `plna-enroll` mint/verify/apply; catalogued `iotd` / `gpiod` / `aid`.

### Earlier (0.16–0.14)

Hard-core boot gates, RO cells, offline voice scaffold, planogram `.plna`, SDK ABI 1.0.

---

## Security rules (non-negotiable)

- Apps → brokers + capability tokens only (no raw sockets / `/dev` / GPIO sysfs from `apps/`)
- Tokens: HMAC-SHA-512 (or stronger); enroll profiles: **Ed25519**
- Unsigned or hash-mismatched `.plna` / enroll → **DENIED**
- Offline voice → allowlisted `plna.intent.*` only (never shell / `apt`)
- Do not commit `keys/`, `.env`, private `.pem`, or voice weights (`*.gguf`, `ggml-*.bin`)

---

## Build

```bash
sudo apt install build-essential cmake ninja-build pkg-config libssl-dev squashfs-tools
cmake -S . -B build -G Ninja
ninja -C build
```

Rust store (optional):

```bash
cd rust && cargo test --workspace && cargo build -p plna-stored
```

Dev keys: `keys/dev/` via demo (**gitignored**). Voice weights: `.cache/voice-models/` (**gitignored**).

```bash
./scripts/bootstrap_demo.sh
./build/system/plna-shell/plna-shell --wayland --root sysroot \
  --launch ./build/apps/retail_planogram/planogram
```

Enroll / OOBE smoke:

```bash
# mint: tools/plna-enroll  |  hub UI: apps/hub_dashboard
# apply: plna-shell --oobe-apply --root <sys> --enroll-profile <json> \
#         --hub-pub <hub.pub> --hub-store <dir> --owner-pin '...'
```

---

## Copyright

Copyright © 2026 **devopstem**.  
Licensed under the [GNU General Public License v3.0](LICENSE).  
Third-party components remain under their upstream licenses.
