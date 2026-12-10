# PLNA OS — System requirements

**Security by [devopstem](https://github.com/devopstem).**  
Target hardware for a **site Hub PC** and **terminals** (phone / panel / SCO / club controller). Numbers are **product targets** for field boards — host scaffold builds today do not flash devices ([ADR-003](ADR-003-verified-boot-ab-images.md) stubs).

Style: **Minimum** = boots and runs blank enroll; **Recommended** = comfortable store + Wi‑Fi + day-long venue load.

---

## Hub PC (`boards/generic-pc-hub`, `site.hub`)

Site brain: Hub OOBE / Home, enroll mint, local `.plna` store, optional offline voice.

| | **Minimum** | **Recommended** |
|--|-------------|-----------------|
| **OS role** | PLNA Hub image (UEFI A/B) | same |
| **CPU** | x86_64, 2 cores (SSE4.2+) | x86_64, 4+ cores |
| **RAM** | **4 GB** | **8 GB** (16 GB if offline voice on) |
| **Storage** | **64 GB** SSD (A/B system + userdata) | **256 GB** SSD/NVMe (local Store catalog + packages) |
| **GPU / display** | DRM/KMS + Wayland-capable output | 1080p+ panel or HDMI |
| **Network** | Ethernet **or** Wi‑Fi (NetworkManager / `nmcli`) | Ethernet + Wi‑Fi failover |
| **TPM** | Optional — status `NO-HW-ROOT` / stub seal without `/dev/tpm*` | TPM 2.0 + tpm2-tss → `HW-ROOT` seal for `site-hub` ([ADR-014](ADR-014-revoke-epoch-trust.md)) |
| **Partition budget** | ~44 GiB fixed slots in `board.json` + free userdata | leave headroom for `.plna` under `data/hub-store/` |

**Notes**

- Blank image is light; **Store packages and voice weights** drive disk/RAM — plan **256 GB** for clubs that host many `.plna`.
- Do **not** treat a general desktop Linux install as the Hub — same Zero Trust image, Hub claim role.

---

## Terminal — phone / merchandiser (`boards/generic-phone`)

| | **Minimum** | **Recommended** |
|--|-------------|-----------------|
| **CPU** | aarch64, 4 cores | aarch64 mid-tier SoC |
| **RAM** | **2 GB** | **4 GB** |
| **Storage** | **16 GB** flash | **32 GB**+ |
| **Camera** | Optional (QR via `camerad` / OOBE path) | Rear camera for enroll QR |
| **Network** | Wi‑Fi | Wi‑Fi + optional WWAN |
| **Display** | 720p touch | 1080p touch |

---

## Terminal — Game Club controller (`boards/generic-pi-club`)

| | **Minimum** | **Recommended** |
|--|-------------|-----------------|
| **CPU** | aarch64 (Pi-class) | Pi 4 / CM4 class or better |
| **RAM** | **2 GB** | **4 GB** |
| **Storage** | **16 GB** | **32 GB** (microSD or eMMC) |
| **I/O** | GPIO / UART as board HAL | same + camera if used |
| **Network** | Wi‑Fi | Wi‑Fi + Ethernet if available |

---

## Build / developer host (not the venue Hub)

To compile this tree on a Linux PC:

| | **Minimum** |
|--|-------------|
| **CPU** | x86_64, 2 cores |
| **RAM** | **8 GB** (CMake + Rust Store workspace) |
| **Storage** | **20 GB** free (`build/`, `rust/target/`, deps) |
| **OS** | Debian / Ubuntu / Kali (see root README apt list) |
| **Toolchain** | CMake + Ninja + GCC; Rust **1.88.0** (`rust/rust-toolchain.toml`) |

---

## What we do **not** claim

- These figures are **not** a Windows “GTA install size” for a consumer Steam build — PLNA is a **kiosk / venue OS**.
- Factory zip / OTA from `mkimage` are **placeholder images** until a real BSP.
- Offline voice (Whisper / GGUF / Piper) needs **extra RAM and tens of GB** under `.cache/voice-models/` — not part of Minimum Hub.

Canonical product contract: [ADR-011](ADR-011-hub-enroll-blank-device.md). Store: [ADR-013](ADR-013-plna-store.md).
