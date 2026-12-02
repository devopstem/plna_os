# ADR-007: PLNA Ecosystem Capabilities — Retail / Smart Home / Game Club

| Field | Value |
|-------|-------|
| **Status** | Accepted (Product Contract) |
| **Date** | 2026-11-29 |
| **Author** | Security by devopstem |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md), [ADR-003](ADR-003-verified-boot-ab-images.md), [ADR-004](ADR-004-ui-stack-glass-wayland.md) |

---

## Context

PLNA OS is **not** a general-purpose Linux desktop for programmers. It is a specialized OS for **devopstem ecosystems**:

| Domain | Examples |
|--------|----------|
| **Retail** | Smart Planogram, merchandiser tablets, scales, fiscal printers, barcode scan |
| **Smart home / venue** | ESP32 lamps, HVAC, locks; MQTT fabric |
| **Game Club** | Kiosk tablets, GPIO relays (lights/doors), cameras, voice Daemon |

Apps never own Wi-Fi, BLE, camera, mic, GPIO, or MQTT sockets raw. Everything goes through **C++ core brokers** + capability tokens (Zero Trust IPC).

Machine-readable catalog: [`schemas/capabilities.catalog.json`](../schemas/capabilities.catalog.json).

---

## Decision — five layers

```
L5  PLNA UI          Wayland shell · glass · Daemon orb · kiosk lock
L4  App Runtime      Kotlin/ART + C++ apps (.plna only)
L3  Core Services    netd · bled · locd · mqttd · camerad · audiod · iotd
                     gpiod · usbd · powerd · securityd · voiced · packaged …
L2  HAL              Wi-Fi / BLE / GNSS / V4L2 / PipeWire / GPIO / TPM / USB
L1  Hardware         Phone · tablet · RPi/Orange Pi · ESP32 edge · TPM
```

---

## Service map (scaffold status)

| Daemon | Status (scaffold) | Domain |
|--------|-------------------|--------|
| `ipcd` / `securityd` / `datad` / `notifd` | **Working** | Core Zero Trust |
| `netd` | **Partial** (DNS/HTTP + Wi-Fi stub) | Real wpa_supplicant / modem next |
| `camerad` | **Partial** (synthetic still) | Expand: V4L2 + barcode |
| `plna-shell` | **Partial** (Cairo + kiosk + Daemon orb; v0.15 planogram on host Cairo) | Skia later |
| `packaged` | **Working** | `.plna` |
| `voiced` | **Partial** (intent stub) | Wake-word + ASR + audiod |
| `audiod` | **HAL** (ALSA nodes + PipeWire detect) | PCM playback |
| `bled` | **HAL** (sysfs adapters + bluetoothctl) | iBeacon RSSI scan |
| `locd` | **HAL** (GNSS/USB tty probe) | NMEA parse |
| `mqttd` / `iotd` | **HAL** (TCP :1883 probe + allow-list) | Full MQTT client |
| `gpiod` | **HAL** (sysfs export/write if permitted) | Real libgpiod |
| `usbd` | **HAL** (USB sysfs enum) | Fiscal/scale protocol |
| `powerd` | **HAL** (`/sys/class/power_supply`) | — |
| `netd` | **HAL** (`/sys/class/net` + wlan state) | wpa_supplicant drive |
| `camerad` | **HAL** (V4L2 QUERYCAP if `/dev/video*`) | Frame→PNG grab |
| `inputd` | **HAL** (`/dev/input/event*`) | libinput calib UX |
| `updated` | **Partial** (A/B stage stub) | Real flash + verity |
| `libplna-hal` | **Working** (sysfs/V4L2/BT/audio probe) | Deep drivers |
| `libplna-sdk` | **Working** (C++/C/JNI) | **ABI 1.0 frozen** |

---

## Permission catalog (ecosystem)

See [`schemas/capabilities.catalog.json`](../schemas/capabilities.catalog.json) and [ADR-008](ADR-008-hard-core-security.md) for OEM-restricted mint rules (`SYSTEM_UPDATE`, `GPIO_CONTROL`, …).

---

## Implementation phases

| Phase | Deliverable |
|-------|-------------|
| **P0–P3 scaffold** | **Done** — all brokers stubbed + SDK + harden + TPM stub |
| **HAL probe (v0.13)** | **Done** — `libplna_hal`; real nodes when present, stub otherwise |
| **SDK ABI + first `.plna` (v0.14)** | **Done** — SDK ABI 1.0; `plna-spawn` / `securityd mint --root --package` derive `PLNA_CAP_TOKEN` from installed `manifest.permissions`; first product app `com.plna.retail.planogram` |
| **Planogram glass UI (v0.15)** | **Host Cairo path** — first product app UI via `plna-shell --wayland`; headless still works; SDK ABI 1.0 unchanged; Skia/Vulkan remains the production target |
| **Hardware deep** | Real V4L2 grab / BlueZ / MQTT client / libgpiod / wpa / PipeWire play |
| **P4** | ART Kotlin apps; Skia UI; factory images on reference boards |

---

## Consequences

**Positive:** clear product identity; every HW feature has one broker.

**Non-goals:** general apt, arbitrary browsers in kiosk, apps opening raw BLE/MQTT/GPIO.

**Deployment model:** blank image until signed QR enroll from a site hub; hub-only `.plna` distribution — [ADR-011](ADR-011-hub-enroll-blank-device.md).
