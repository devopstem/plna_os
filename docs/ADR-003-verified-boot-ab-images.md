# ADR-003: Verified Boot, A/B Slots & Device Image Formats

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-11-29 |
| **Author** | Security by digopstem |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md) |
| **Related** | [ADR-004](ADR-004-ui-stack-glass-wayland.md), `schemas/flash.schema.json`, `tools/mkimage` |

---

## Context

PLNA OS is a full device OS (Hardened Linux userspace), not an Android/iOS app. A smartphone must receive:

1. A **factory / recovery** flash that bootloader tooling already understands.
2. An **OTA** payload that writes the inactive A/B slot safely.
3. **App packages** separately as `.plna` (already defined in ADR-001).

System dependencies (libc++, ART, Wayland, daemons, `libplna-*`) ship **inside** the verified `/system` + `/plna` slots — never via apt/pip on-device.

---

## Decision

| Artifact | Format | Consumer |
|----------|--------|----------|
| Factory package | `plna-factory-<board>-<ver>.zip` | OEM / unlockable-bootloader flash (`fastboot`) |
| Partition images | Android-compatible **sparse** ext4/erofs + **dm-verity** hashtree | Bootloader / `fastboot flash` |
| OTA payload | `.plnaimg` (signed index + per-partition blobs) | On-device `updated` daemon |
| App packages | `.plna` (SquashFS + manifest + Ed25519) | `packaged` after OS boot |
| Trust chain | ROM/OTP → signed bootloader → signed boot → dm-verity roots | Kernel lockdown + policy |

**Rejected as OS carriers:** APK, IPA, AppImage, Docker images.

---

## 1. GPT / A/B partition layout

```
boot_a / boot_b          kernel + initramfs (AVB-signed)
vbmeta_a / vbmeta_b      chained vbmeta (optional on early boards)
system_a / system_b      /system  RO + dm-verity
plna_a / plna_b          /plna    RO + dm-verity (themes, voice, pubkeys)
vendor                   /vendor  RO + dm-verity (optional OEM)
userdata                 /data    RW, fscrypt  (app images under app-images/)
misc                     bootloader control (active slot, boot tries)
```

Mount rules match ADR-001 §2: verity mounts stay RO; apps write only under `/data/apps/<pkg>` via Landlock.

---

## 2. Factory package (`plna-factory-*.zip`)

```
plna-factory-<board>-<ver>.zip
├── flash.json              # machine-readable flash plan (see schema)
├── gpt/partition_table.txt # optional human + sgdisk script
├── images/
│   ├── boot.img
│   ├── vbmeta.img
│   ├── system.img          # flashed to system_a on first install
│   ├── plna.img            # flashed to plna_a
│   └── vendor.img          # optional
└── SIGNATURE.ed25519       # over flash.json + image digests
```

`flash.json` lists ordered `fastboot` steps, slot targets, and SHA-512 digests. Schema: [`schemas/flash.schema.json`](../schemas/flash.schema.json).

Example install (host):

```bash
unzip plna-factory-generic-phone-0.6.0.zip -d /tmp/plna-flash
# tools/mkimage print-flash --flash /tmp/plna-flash/flash.json
fastboot flash boot_a   images/boot.img
fastboot flash system_a images/system.img
fastboot flash plna_a   images/plna.img
fastboot set_active a
fastboot reboot
```

Host scaffold does **not** run real `fastboot`; `tools/mkimage` emits layouts and digests only.

---

## 3. OTA payload (`.plnaimg`)

```
plna-ota-<ver>.plnaimg          # directory or zip-equivalent container
├── index.json                  # version, board, slot plan, digests
├── payloads/
│   ├── boot.img
│   ├── system.img
│   └── plna.img
└── SIGNATURE.ed25519           # Ed25519 over canonical index.json
```

Schema: [`schemas/plnaimg.schema.json`](../schemas/plnaimg.schema.json).

### State machine (`updated`)

```
IDLE
  │ receive .plnaimg + verify signature + board match
  ▼
VERIFY_PAYLOADS   (digests, size, min_platform)
  │
  ▼
WRITE_INACTIVE    (system_b/plna_b/boot_b when active=a)
  │
  ▼
SET_SLOT_TRY      (bootloader: try inactive once)
  │
  ▼
REBOOT
  │
  ├─ boot attestation OK → MARK_SUCCESS (active = new)
  └─ boot fail / watchdog → ROLLBACK (active = previous)
```

Rollback is mandatory: failed verity or userspace health check must not leave the device on a broken slot.

---

## 4. What ships inside the OS image

Baked into `/system` + `/plna` (not downloaded at flash time):

- `plna-init`, `ipcd`, `securityd`, `packaged`, `datad`, `notifd`, `netd`, `camerad`, `voiced`, `updated`, `plna-shell`
- libc++, ART (when enabled), Wayland/Skia/Vulkan stack, `libplna-*`
- seccomp profiles, MAC policy stubs, theme packs

App-level deps stay inside each `.plna` SquashFS; shared platform ABI comes only from `/system/lib` via SDK.

---

## 5. Build entrypoint

```text
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist/
  → dist/plna-factory-generic-phone-<ver>/
  → flash.json + placeholder images + digests

./tools/mkimage/mkimage ota --board boards/generic-phone --out dist/
  → dist/plna-ota-<ver>.plnaimg/
```

Until a real board BSP lands, images are **stubs** (zero-filled or minimal headers) with correct names and digests so CI can validate packaging without hardware.

---

## Consequences

**Positive:** one story for phone + IoT appliances; fastboot-friendly; A/B + verity matches ADR-001; apps stay `.plna`.

**Costs:** need board-specific bootloader/AVB keys; `updated` daemon + health checks; sparse/erofs tooling in CI.

**Follow-ups:** ADR for AVB key ceremony; real BSP for first reference phone; wire `updated` to ipcd once userspace is device-ready.
