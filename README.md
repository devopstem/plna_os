# PLNA OS

**v0.17.0** — Security by **devopstem**.  
Specialized Zero Trust OS for **retail**, **smart home**, **Game Club**, self-checkout, and related kiosks — **not** a general Linux desktop.

[![CI](https://github.com/devopstem/plna_os/actions/workflows/ci.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/ci.yml)
[![CodeQL](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=devopstem_plna_os&metric=alert_status)](https://sonarcloud.io/dashboard?id=devopstem_plna_os)

**License:** [PLNA Proprietary Source License 1.0](LICENSE) — © 2026 **devopstem**. You may use and build products on PLNA OS; you must keep copyright and “Security by **devopstem**” attribution. See [LICENSE](LICENSE) for the full terms (source-available, not public-domain / not GPL).

---

## What this release is

One userspace platform, many device roles:

| Piece | Role |
|-------|------|
| Blank image | Device does not know club / shop / home until enroll |
| Hub (PC / mini-PC) | Dashboard, rooms/lanes, local `.plna` store, mint enroll |
| Terminals | Phone / tablet / SCO panel — language → Wi‑Fi → QR → apps |
| Brokers | Apps never own Wi‑Fi, camera, mic, GPIO, MQTT raw |

Stable command ids (`plna.cmd.iot.light.set`, door, HVAC, …), intents, and roles live in `schemas/` and are enforced fail-closed in `iotd` / `gpiod` / `aid` / `plna-enroll`.

---

## Architecture docs

| ADR | Topic |
|-----|--------|
| [ADR-001](docs/ADR-001-plna-os-architecture.md) | System architecture |
| [ADR-003](docs/ADR-003-verified-boot-ab-images.md) | Factory zip / `.plnaimg` OTA / A/B flash |
| [ADR-004](docs/ADR-004-ui-stack-glass-wayland.md) | UI: C++ System UI + Kotlin apps → Skia/Wayland |
| [ADR-007](docs/ADR-007-ecosystem-capabilities.md) | Capabilities → brokers & permissions |
| [ADR-008](docs/ADR-008-hard-core-security.md) | Hard core TCB — **no asm cosplay** |
| [ADR-009](docs/ADR-009-immutable-root-and-cells.md) | RO system + RW cells (`noexec`) |
| [ADR-010](docs/ADR-010-offline-voice-ai.md) | Offline Daemon: Whisper + GGUF + Piper |
| [ADR-011](docs/ADR-011-hub-enroll-blank-device.md) | Hub + blank device + QR enroll |
| [ADR-012](docs/ADR-012-platform-command-surface.md) | `plna.cmd.*` / intents / roles (long-lived) |
| [CI/CD gates](docs/CI-CD-QUALITY-GATES.md) | CI + SonarCloud AI Code Assurance + CodeQL |

**Installers:** phone/panel → `plna-factory-*.zip` (fastboot A/B); hub board → `boards/generic-pc-hub` (ISO target). Apps → signed `.plna` only.  
**UI:** System UI = C++; product apps = Kotlin (Compose-like) on one `libplna-ui` path.  
**SDK ABI:** `libplna-sdk` **1.0** unchanged in 0.17.

```bash
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist
./tools/mkimage/mkimage ota --board boards/generic-phone --out dist
```

---

## v0.17.0 highlights — hub enroll + command surface

- **ADR-011 / ADR-012** — blank-until-enroll; device roles; frozen `plna.cmd.*` / `plna.intent.*`
- **`plna_catalog`** — commands, intents, enroll validate + **Ed25519** sign/verify
- **`iotd`** — catalogued light / door / HVAC / scene (deny unknown methods)
- **`gpiod`** — writes only as `plna.cmd.gpio.write`
- **`aid`** — intents allow-list only; maps to `command` when actuator
- **`plna-enroll`** — `mint` / `verify` / `apply`; `apps[]` from hub-store → sha256(`content.sqfs`) → `packaged install`
- **`products.schema.json`** — product catalogs are hub data packs, **not** baked into the OS image
- Boards: `generic-phone`, `generic-pi-club`, **`generic-pc-hub`**

### Earlier (0.16)

Hard-core boot gates, netns/seccomp, ADR-009 RO cells, ADR-010 offline voice scaffold, Sonar AI / CodeQL gates.

### Earlier (0.15–0.14)

Planogram glass UI on host Cairo/Wayland; SDK ABI 1.0; first product `.plna` (`com.plna.retail.planogram`).

---

## Security rules (non-negotiable)

- Apps → brokers + capability tokens only (no raw sockets / `/dev` / GPIO sysfs from `apps/`)
- Tokens: HMAC-SHA-512 (or stronger); enroll profiles: **Ed25519**
- Unsigned or hash-mismatched `.plna` / enroll → **DENIED**
- Offline voice → allowlisted `plna.intent.*` only (never shell / `apt`)
- Do not commit `keys/`, `.env`, private `.pem`, or voice weights (`*.gguf`, `ggml-*.bin`)

---

## Build deps (Debian / Kali / Ubuntu)

```bash
sudo apt install build-essential cmake ninja-build pkg-config libssl-dev squashfs-tools
```

Dev keys: `keys/dev/` via demo (**gitignored**). Voice weights: `.cache/voice-models/` (**gitignored**).

```bash
./scripts/fetch_offline_voice_models.sh sysroot   # optional
./scripts/bootstrap_demo.sh
./build/system/plna-shell/plna-shell --wayland --root sysroot \
  --launch ./build/apps/retail_planogram/planogram
```

Enroll smoke (after build):

```bash
# mint / verify / apply — see tools/plna-enroll; apps need --hub-store + publisher pubs under sysroot/plna/keys/publishers/
```

---

## Copyright

Copyright © 2026 **devopstem**. All rights reserved.  
Licensed under the [PLNA Proprietary Source License 1.0](LICENSE).  
Third-party components remain under their upstream licenses.
