# PLNA OS

**v0.22.0** — Security by **devopstem**.

Hardened **userspace** OS for **Game Club**, **retail** (incl. self-checkout / КСО), **smart home** panels, and related kiosks — **not** a general Linux/Android desktop, sideload playground, or “install like Windows then pick 40 packages.”

[![CI](https://github.com/devopstem/plna_os/actions/workflows/ci.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/ci.yml)
[![CodeQL](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=devopstem_plna_os&metric=alert_status)](https://sonarcloud.io/dashboard?id=devopstem_plna_os)

**License:** [GNU GPL v3](LICENSE) — © 2026 **devopstem**. Keep “Security by **devopstem**” in user-facing and security docs. Third-party components stay under their own licenses.

**Security:** see [SECURITY.md](SECURITY.md) (reporting, Zero Trust bans, honest scaffold limits). Product contract: [ADR-011](docs/ADR-011-hub-enroll-blank-device.md).

**Site (index for search / AI crawlers):** [devopstem.github.io/plna_os](https://devopstem.github.io/plna_os/) — enable in GitHub → **Settings → Pages** → Source: **Deploy from a branch** → Branch **`main`** / folder **`/docs`**. Includes JSON-LD, `robots.txt`, `sitemap.xml`. No custom domain until you own one (schemas still say `plna.os` aspirationally).

---

## What this OS is (and is not)

**One blank OS image** → a site **Hub PC** owns the business → **terminals enroll by QR** (role, apps, config). Same Zero Trust rules on PC and tablet: apps never own raw HW/net.

| Typical kiosk / Android / Linux | PLNA |
|---------------------------------|------|
| Image ships a full app suite “just in case” | **Blank** until enroll — saves RAM, storage, power |
| Role baked at build or a 20+ screen wizard | **Short path**: language → network → QR |
| Apps from Play / apt / USB sticks | Apps only from the **site hub** (signed `.plna`) |
| Admin password printed in the box | **No factory club password** — owner sets PIN at claim; **Shamir 3-of-5 recovery shares** for PIN reset only ([custody](docs/RECOVERY-SHARES-CUSTODY.md)) |
| App talks GPIO / MQTT / camera directly | **Brokers only** (`gpiod`, `mqttd`, `camerad`, …) |
| One “smart” tablet runs the whole venue | **Hub + many thin** room / lane / handset terminals |
| Business logic forked into the OS | Business UI in **`.plna`**; OS stays the platform |

### How a site deploys

| Piece | Role |
|-------|------|
| Blank image | Device does not know club / SCO / home until enroll |
| Hub (PC / mini-PC) | Hub OOBE → glass Home; mint enroll QR; local `.plna` store (TLS **loopback by default**; LAN bind opt-in) |
| Terminals | Language → Wi‑Fi / offline → scan QR → apps + kiosk (`netd` → `nmcli` connect; stub only with `PLNA_DEMO=1`) |
| Brokers | Mediated Wi‑Fi, camera, mic, GPIO, MQTT — no raw sockets / `/dev` from `apps/` |

IPC: capability tokens (HMAC-SHA-512+), audience checks, Landlock, **fail closed**.

---

## System requirements (like a game box — but for a venue)

Full tables: **[docs/SYSTEM-REQUIREMENTS.md](docs/SYSTEM-REQUIREMENTS.md)**. Summary:

| Role | Min RAM | Min storage | Recommended |
|------|---------|-------------|-------------|
| **Hub PC** (`generic-pc-hub`) | **4 GB** | **64 GB** SSD | **8 GB** / **256 GB** (local Store) |
| **Phone / panel** | **2 GB** | **16 GB** | **4 GB** / **32 GB** |
| **Club controller (Pi-class)** | **2 GB** | **16 GB** | **4 GB** / **32 GB** |
| **Dev build host** | **8 GB** | **20 GB** free | Rust **1.88.0** + CMake/Ninja |

CPU: Hub **x86_64**; terminals **aarch64**. NetworkManager (`nmcli`) for Wi‑Fi. Field flash is still BSP-stub until boards ship — these are **product targets**.

---

## Architecture docs

| ADR | Topic |
|-----|--------|
| [ADR-001](docs/ADR-001-plna-os-architecture.md) | System architecture |
| [ADR-003](docs/ADR-003-verified-boot-ab-images.md) | Factory zip / `.plnaimg` OTA / A/B — **host scaffold stubs** until BSP |
| [ADR-004](docs/ADR-004-ui-stack-glass-wayland.md) | UI: C++ System UI + apps on Wayland (Cairo host prototype) |
| [ADR-007](docs/ADR-007-ecosystem-capabilities.md) | Capabilities → brokers & permissions |
| [ADR-008](docs/ADR-008-hard-core-security.md) | Hard core TCB — **no asm cosplay** |
| [ADR-009](docs/ADR-009-immutable-root-and-cells.md) | RO system + RW cells (`noexec`) |
| [ADR-010](docs/ADR-010-offline-voice-ai.md) | Offline voice scaffold (engines **off** by default) |
| [ADR-011](docs/ADR-011-hub-enroll-blank-device.md) | Hub + blank device + QR enroll |
| [Recovery custody](docs/RECOVERY-SHARES-CUSTODY.md) | Shamir **3-of-5** share custody (PIN reset only) |
| [ADR-012](docs/ADR-012-platform-command-surface.md) | `plna.cmd.*` / intents / roles |
| [ADR-013](docs/ADR-013-plna-store.md) | PLNA Store — Hub / Terminal, TLS, `.plna` |
| [CI/CD gates](docs/CI-CD-QUALITY-GATES.md) | CI + style + Semgrep + Sonar AI Code Assurance + CodeQL |
| [CONTRIBUTING.md](CONTRIBUTING.md) | PR bar: Google-style clang-format, bots, CODEOWNERS, Zero Trust |
| [Enduring checklist](docs/CHECKLIST-ENDURING.md) | **Main** day/audit board: what + why; done vs open; stub honesty |
| [System requirements](docs/SYSTEM-REQUIREMENTS.md) | Hub / terminal / build host min & recommended |
| [SECURITY.md](SECURITY.md) | Supported versions, vuln reporting, scaffold honesty |

**Installers (scaffold):** `mkimage` emits placeholder factory/OTA images — does **not** run `fastboot` or flash devices. Hub board profile: `boards/generic-pc-hub`.  
**UI:** System UI = C++ (`plna-shell` + Cairo); product apps = native C++ Wayland clients on brokered IPC (Kotlin/ART path not shipped).

```bash
# Placeholder images only (see tools/mkimage/README.md) — not a device flash.
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist
./tools/mkimage/mkimage ota --board boards/generic-phone --out dist
```

---

## v0.22.0 highlights

- **Lost-Hub Steps 1 / 1b / 2** — signed `site_enroll_epoch` + raise-only `.floor`; LAN `GET /v1/site_epoch` watermark via plna-stored + netd `http_get_hub`; recovery-gated `enroll.rotate_hub_keys` (Shamir 3-of-5) + `GET /v1/hub_rotate` / `ApplyLanHubKeyRotate`; headless `hub-dashboard --rotate-hub-keys` (3 shares on stdin only) ([ADR-014](docs/ADR-014-revoke-epoch-trust.md))
- **Hub rooms catalog** — `data/hub/rooms.json` + `enroll.rooms_*`; dashboard Rooms pane (inventory, not seat map)
- **Hub OOBE / Setup UX** — claimable-only `site.hub`; recovery layout; Wi‑Fi empty honesty; OSK/menu cleanup
- **Path jail reads** — epoch JSON via `JoinUnder` + `open(O_NOFOLLOW)` (fail closed)

## v0.21.0 highlights

- **Hub LAN Store field path** — claim `EnsureHubTls` + `hub.tls.pin` → mint embeds `tls_pin_sha256`; store port **8743**; `scripts/run_hub_store.sh` (loopback default / `PLNA_HUB_LISTEN_ADDR`)
- **Dashboard** — LAN IPv4 via `netd ifaces`; enroll QR + room/lane presets; Fleet pane + headless `--revoke` over `enroll.revoke`
- **ipcd enroll gate** — re-verify persisted enroll before IOT/GPIO/SESSION caps (fail closed)
- **CI** — `actions/cache@v6`; Sonar `projectVersion` **0.21.0** (toolchain stays **1.88.0** — Dependabot 1.120 closed, CI failed)

## v0.20.0 highlights

- **Device revoke** — signed `device_pub` CRL via `securityd enroll.revoke`; terminal wipe-on-fetch ([ADR-014](docs/ADR-014-revoke-epoch-trust.md))
- **Anti-rollback** — `min_security_epoch` on `.plna` + `data/system/security_epoch.json` watermark
- **Honest TPM** — `trust_level` `HW-ROOT` / `DEGRADED` / `NO-HW-ROOT`; optional tpm2-tss NV seal for `site-hub`

## v0.19.2 highlights

- **Shamir recovery 3-of-5** — claim shows five share QR/codes (`PLNA-RSHARE`); any **3** reset owner PIN; strict parse/combine/HMAC; burn + remint after success ([custody runbook](docs/RECOVERY-SHARES-CUSTODY.md), [ADR-011](docs/ADR-011-hub-enroll-blank-device.md))
- **Hub Home / Settings polish** — Settings cards + toast on save/error; window chrome (− □ ×); dual-field OOBE password + confirm; Appearance/`glass_neon` theme persist in demo
- **Docs / site** — README, `docs/index.html`, Pages custody link, version **0.19.2**

### v0.19.1

- **Broker plane harden** — `AcceptBrokerPeer` on C++ brokers; scaffold IPC secret `plna-dev-secret` **DENIED** unless `PLNA_DEMO=1` or `PLNA_IPC_SECRET` (ipcd + brokers + `plna-stored`)
- **Landlock** — reject `filesystem_rules` under platform cells (`run/plna-ipc`, `data/system`, `data/hub/keys`, `data/hub-store`); all `--no-*` sandbox strips require `PLNA_DEMO=1`; **field** (`device_mode` / boot-ok) refuses strips and spawn-override even with demo
- **CI honesty** — `tests/` force `-UNDEBUG` under `RelWithDebInfo` so crypto/IPC/SQL/PIN asserts actually run
- **Hub Settings / Home** — F2 Danger Zone: factory reset wipes enroll mints and returns to Hub OOBE; no fake reboot/shutdown buttons; power UI hides stub battery `%`
- **Hub Home chrome** — idle `hub_name` hero + date/net line; lerped dock hover + labels; Launchpad friendly titles; Devices then = mint list (Fleet revoke landed in v0.20/v0.21 — still not live telemetry)
- **Docs** — README / site / `SECURITY.md` + [system requirements](docs/SYSTEM-REQUIREMENTS.md) (Hub 4 GB / 64 GB min, 256 GB Store recommended)

### v0.19.0

- **Hub PC OOBE** (`site.hub` / `generic-pc-hub` only) — language (EN/RU) → network (Offline / `netd` `wifi_scan`) → hub name → strong owner password → self-signed Ed25519 claim → sign-in → welcome
- **Hub Home** — after claim: clock + hub name + bottom dock (Launchpad / **Store** / Devices / Network / Settings / Lock); Devices then = mint list (see Fleet revoke in v0.20/v0.21)
- **F2 System Setup** — theme / language / brightness / network / Danger Zone; owner unlock accepts **full keyboard** passwords (same secret as Hub OOBE); no reboot/shutdown API in `powerd` yet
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
- Demo / allow flags never default-on in production paths — see [SECURITY.md](SECURITY.md)
- CI bots are TCB: GitHub Actions CI, CodeQL (`security-and-quality` + `security-extended`), SonarCloud Quality Gate + **AI Code Assurance** (`sonar.qualitygate.wait=true`) — see [docs/CI-CD-QUALITY-GATES.md](docs/CI-CD-QUALITY-GATES.md)

---

## Build

```bash
sudo apt install build-essential cmake ninja-build pkg-config libssl-dev \
  squashfs-tools libwayland-bin libxkbcommon-dev
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
ninja -C build
ctest --test-dir build --output-on-failure
bash scripts/ci_static_gates.sh
```

Rust Store (also in GA CI via `scripts/ci_rust_store.sh`, toolchain **1.88.0**):

```bash
bash scripts/ci_rust_store.sh
# or: cd rust && cargo test --workspace --locked && cargo build -p plna-stored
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
