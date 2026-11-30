# ADR-004: UI/UX Stack — Glass Wayland + Dual Language Path

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-11-29 |
| **Author** | Security by devopstem |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md) §4 |
| **Related** | [ADR-003](ADR-003-verified-boot-ab-images.md), `system/themes/glass_neon.json` |

---

## Context

PLNA needs a distinct glass/neon UX on phones and retail panels without pulling Chromium into the TCB. ADR-001 chose Wayland + Skia/Vulkan. This ADR locks **languages** and the **single render path** so System UI and apps do not diverge visually or in security boundary.

---

## Decision

| Layer | Language / toolkit | Rendering |
|-------|-------------------|-----------|
| **System UI** (`plna-shell`, lockscreen, HUD, voice orb, notifications chrome) | **C++** + `libplna-ui` | Wayland compositor + **Skia/Vulkan** |
| **Application UI** (retail, smart-home, business flows) | **Kotlin** on ART + Compose-like PLNA UI kit | JNI → `libplna-sdk` → **same** `libplna-ui` / Wayland client |
| **Native performance apps** (optional) | **C++** + `libplna-ui` | Direct Wayland client |
| **Design tokens** | JSON theme packs under `/plna/themes` | Consumed by shell + toolkit; apps do not hardcode neon |

**Rejected as primary app UI:** Flutter, React Native, Electron/Chromium, Qt/QML as default (Qt remains emergency fallback only).

Host scaffold today uses Cairo inside `plna-shell` — that is a **prototype**. Production path is Skia/Vulkan as below.

**v0.15:** the first product app (`com.plna.retail.planogram` / `planogram`) is the first UI on this host Cairo/Wayland path. Headless IPC still works without a compositor. Skia/Vulkan remains the production target; Cairo is not the device path.

---

## 1. Architecture

```
┌──────────────────────────────────────────────────────────┐
│ Kotlin App (Compose-like PLNA UI)                        │
│        │ JNI                                             │
│        ▼                                                 │
│ libplna-sdk.so  ←── capability token (sealed memfd)      │
│        │                                                 │
│        ▼                                                 │
│ libplna-ui (scene graph, glass materials, text)          │
│        │  wl_surface / xdg-shell / plna_glass_v1         │
└────────┼─────────────────────────────────────────────────┘
         │
┌────────▼─────────────────────────────────────────────────┐
│ C++ System UI plugins + plna-shell (compositor)          │
│   Vulkan primary · Skia 2D/glass blur · DRM/KMS          │
│   notifd / voiced chrome as shell layers                 │
└──────────────────────────────────────────────────────────┘
```

One scene-graph implementation (`libplna-ui`) prevents dual glass/blur bugs between Kotlin and C++.

---

## 2. `plna_glass_v1` (Wayland protocol sketch)

Compositor-side effects; apps request regions, they do not sample other clients’ pixels.

| Request | Purpose |
|---------|---------|
| `set_blur_region(surface, x, y, w, h, radius)` | Glassmorphism backdrop blur |
| `set_accent_layer(surface, token)` | Neon accent from theme token id |
| `set_secure(surface)` | FLAG_SECURE — no screenshot/capture via camerad path |
| `set_voice_chrome(visible)` | Shell-owned voice orb (apps never draw mic chrome) |

Protocol draft: [`protocols/plna_glass_v1.xml`](../protocols/plna_glass_v1.xml). Wired into the compositor when leaving host-scaffold nesting.

---

## 3. Language responsibilities

### C++ (System UI)

- `plna-shell` compositor and host/nested display bootstrap
- Lock screen, status HUD, notification shade chrome (with `notifd`)
- Voice orb / waveform (with `voiced`)
- Critical settings that need MAC/`securityd` adjacency

### Kotlin (Apps)

- Product flows: rooms, retail POS screens, IoT cards, lists/forms
- Uses PLNA permissions via SDK (`NETWORK`, `CAMERA`, …) — no raw sockets/V4L2
- UI kit maps Compose-like `@Composable` trees to `libplna-ui` nodes over JNI

### Theme packs

Example: [`system/themes/glass_neon.json`](../system/themes/glass_neon.json)

- Accent, blur radius, type ramp, focus rings
- Loaded by shell; exposed to apps as read-only tokens through SDK

---

## 4. Security rules for UI

1. Apps are Wayland **clients** only; they never become compositor.
2. No global clipboard sniffing; paste is mediated.
3. Screenshots / camera preview only through `camerad` + capability.
4. System alert / full-screen hijack requires signature-restricted `SYSTEM_ALERT`.
5. Kotlin JNI may call only `libplna-sdk` exports — no `dlopen` of arbitrary system libs from app code policy.

---

## 5. Migration from host scaffold

| Now (v0.15 host scaffold) | Target |
|---------------------------|--------|
| Nested Wayland `plna-0` on host | DRM/KMS direct on device |
| Cairo HUD in `plna-shell` + first product app (`planogram`) on host Cairo/Wayland | Skia/Vulkan `libplna-ui` |
| `hello_gui` C++ smoke + planogram glass UI on the Cairo path | Kotlin sample + C++ sample on same toolkit |
| Themes JSON only | Themes + `plna_glass_v1` blur regions |

---

## Consequences

**Positive:** clear split (C++ shell / Kotlin apps), one visual stack, no browser TCB, aligns with Zero Trust IPC.

**Costs:** must build/maintain `libplna-ui` + Kotlin JNI kit; ART bring-up (ADR-005); compositor investment.

**Follow-ups:** `protocols/plna_glass_v1.xml`; skeleton `libs/plna_ui`; Kotlin hello `.plna` after ART stub lands.
