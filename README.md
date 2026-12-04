# PLNA OS

**v0.19.0** — Security by **devopstem**.  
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
| Hub (PC / mini-PC) | First-boot Hub OOBE → glass Home; mint enroll; local `.plna` store (TLS on LAN) |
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

## v0.19.0 highlights

- **Hub PC OOBE** (`site.hub` / `generic-pc-hub` only) — language (EN/RU) → network (Offline / `netd` `wifi_scan`) → hub name → strong owner password → self-signed Ed25519 claim → sign-in → welcome
- **Hub Home** — after claim: clock + hub name + bottom dock (Apps / Devices / Network / Settings / Lock); no desktop file clutter
- **F2 System Setup** — theme / language / brightness; owner unlock accepts **full keyboard** passwords (same secret as Hub OOBE)
- **Owner PIN / Hub password** — HMAC-SHA-512 + salt; Hub policy 8..32 mixed (upper/lower/digit/symbol); re-claim denied
- Demo helper: `scripts/run_hub_oobe_demo.sh` / `--home` (requires `PLNA_DEMO=1` for `--seed-hub-home`)

### Earlier (0.18)

GPL-3.0; ADR-013 PLNA Store (`plna-stored`); terminal OOBE; camerad `decode_qr`; hub dashboard mint/list.

### Earlier (0.17–0.14)

ADR-011/012 enroll + command surface; hard-core boot gates; offline voice scaffold; planogram `.plna`; SDK ABI 1.0.

---

## Security rules (non-negotiable)

- Apps → brokers + capability tokens only (no raw sockets / `/dev` / GPIO sysfs from `apps/`)
- Tokens: HMAC-SHA-512 (or stronger); enroll profiles: **Ed25519**
- Unsigned or hash-mismatched `.plna` / enroll → **DENIED**
- Offline voice → allowlisted `plna.intent.*` only (never shell / `apt`)
- Do not commit `keys/`, `.env`, private `.pem`, or voice weights (`*.gguf`, `ggml-*.bin`)
- CI bots are TCB: GitHub Actions CI, CodeQL (`security-and-quality` + `security-extended`), SonarCloud Quality Gate + **AI Code Assurance** (`sonar.qualitygate.wait=true`) — see [docs/CI-CD-QUALITY-GATES.md](docs/CI-CD-QUALITY-GATES.md)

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

Hub OOBE / Home smoke (needs `WAYLAND_DISPLAY`):

```bash
./scripts/run_hub_oobe_demo.sh          # blank Hub first-boot
./scripts/run_hub_oobe_demo.sh --home   # claimed Hub Home (PLNA_DEMO=1)
```

Enroll / terminal OOBE smoke:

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
