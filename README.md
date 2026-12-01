# PLNA OS

[![CI](https://github.com/devopstem/plna_os/actions/workflows/ci.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/ci.yml)
[![CodeQL](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml/badge.svg)](https://github.com/devopstem/plna_os/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=devopstem_plna_os&metric=alert_status)](https://sonarcloud.io/dashboard?id=devopstem_plna_os)

Security by devopstem — specialized OS for **retail**, **smart home**, and **Game Club** (not a general Linux desktop).

## Architecture docs

| ADR | Topic |
|-----|--------|
| [ADR-001](docs/ADR-001-plna-os-architecture.md) | System architecture |
| [ADR-003](docs/ADR-003-verified-boot-ab-images.md) | Factory zip / `.plnaimg` OTA / A/B flash |
| [ADR-004](docs/ADR-004-ui-stack-glass-wayland.md) | UI: C++ System UI + Kotlin apps → Skia/Wayland |
| [ADR-007](docs/ADR-007-ecosystem-capabilities.md) | HW/SW capabilities → brokers & permissions |
| [ADR-008](docs/ADR-008-hard-core-security.md) | Hard core: TCB, OEM perms, **no asm cosplay** |
| [ADR-009](docs/ADR-009-immutable-root-and-cells.md) | RO system slots + isolated RW cells (`noexec`) |
| [ADR-010](docs/ADR-010-offline-voice-ai.md) | Offline Daemon: Whisper + GGUF LLM + Piper via `voiced`/`aid`/`audiod` |
| [CI/CD gates](docs/CI-CD-QUALITY-GATES.md) | GitHub Actions + SonarCloud **hard** quality gates |

**Device install:** not APK — `plna-factory-*.zip` via fastboot A/B, updates via `.plnaimg`, apps via `.plna`.  
**UI languages:** System UI = C++; apps = Kotlin (Compose-like) on one `libplna-ui` path.  
**Rule:** apps never own Wi-Fi/BLE/camera/mic/GPIO/MQTT raw — only mediated C++ brokers.

```bash
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist
./tools/mkimage/mkimage ota --board boards/generic-phone --out dist
```

## v0.15 highlights — planogram glass UI

- **Planogram glass UI** on the host Wayland/Cairo path (`plna-shell --wayland` nested compositor launching `planogram`)
- **Headless still works** — spawn / `--headless` smoke does not need a compositor
- **`libplna-sdk` ABI 1.0 unchanged** — freeze from v0.14; this release is UI, not an SDK break

Demo: `./scripts/bootstrap_demo.sh` installs `com.plna.retail.planogram` when the tree and binary are present, smokes it via `plna-spawn` (or direct `PLNA_CAP_TOKEN` + `--headless`), and runs a nested Wayland UI smoke when `WAYLAND_DISPLAY` is set.

### v0.14 — SDK ABI 1.0 + first product `.plna`

- **`libplna-sdk` ABI 1.0.0** (C++/C/JNI) — freeze for product apps
- **`plna-spawn`** mints `PLNA_CAP_TOKEN` from the installed package's `manifest.permissions` (OEM-restricted perms dropped) and launches `manifest.entry`
- **`securityd mint --root <sysroot> --package <id>`** derives claims from that same installed manifest
- **First product app:** `apps/retail_planogram` → `com.plna.retail.planogram` `.plna` (hello demo still works)

### HAL probe (from v0.13)

`libs/plna_hal` reads real host nodes when present:

| Broker | Real HAL now | Still stub |
|--------|--------------|------------|
| `powerd` | `/sys/class/power_supply` battery % | — |
| `netd` | `/sys/class/net` ifaces + wlan operstate | wpa_supplicant drive |
| `usbd` | USB sysfs enumeration | fiscal/scale protocol |
| `inputd` | `/dev/input/event*` list | calib UX |
| `audiod` | ALSA nodes + PipeWire detect | PCM playback |
| `gpiod` | sysfs export/write if permitted | logical fallback |
| `camerad` | V4L2 QUERYCAP if `/dev/video*` | frame→PNG grab |
| `bled` | bluetooth sysfs adapters | iBeacon RSSI scan |
| `locd` | GNSS/USB tty probe | NMEA parse |
| `mqttd` | TCP probe :1883 | full MQTT client |

## Internet / camera

Apps never open sockets or V4L2 themselves. Traffic and stills go through:

- `plna.permission.NETWORK` → `plna.service.netd/v1` (`resolve`, `http_get`)
- `plna.permission.CAMERA` → `plna.service.camerad/v1` (`list_devices`, `capture_still`)

`netd` blocks localhost / RFC1918 / link-local / metadata hosts. `camerad` returns a synthetic still PNG for now (real V4L2 later).

## Build deps (Debian/Kali/Ubuntu)

```bash
sudo apt install build-essential cmake ninja-build pkg-config libssl-dev
# runtime/UI (usually already present on a desktop Wayland session):
#   libcairo2 libwayland-client0 libwayland-server0 libpixman-1-0
```

`third_party/host-sdk` ships `wayland-scanner`, `squashfuse`, protocol XML, and
x86_64 link libs for cairo/wayland. Nested UI smoke needs `WAYLAND_DISPLAY`.

Dev signing keys are generated under `keys/dev/` by the demo script and are **gitignored**.

## Run demo

```bash
./scripts/bootstrap_demo.sh
./build/system/plna-shell/plna-shell --wayland --root sysroot \
  --launch ./build/apps/retail_planogram/planogram
```

`hello_gui` remains a compositor smoke client. Apps see `WAYLAND_DISPLAY=plna-0` (PLNA compositor), while the shell window is on the host compositor. Without `WAYLAND_DISPLAY`, bootstrap skips the nested UI section and still passes on the headless path.
