# ADR-011: Hub + blank device + signed enroll (product contract)

| Field | Value |
|-------|-------|
| **Status** | Accepted (Product Contract) |
| **Date** | 2026-12-03 (recovery 3-of-5: 2026-12-09) |
| **Author** | Security by **devopstem** |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md), [ADR-003](ADR-003-verified-boot-ab-images.md), [ADR-007](ADR-007-ecosystem-capabilities.md), [ADR-008](ADR-008-hard-core-security.md), [ADR-009](ADR-009-immutable-root-and-cells.md) |

---

## Context

Stakeholders need a single written answer to: *what is PLNA for, how does a club/store/home actually deploy it, and what can this OS do that a generic Android/Linux kiosk cannot?*

This ADR freezes the **deployment and identity model** discussed for Game Club, retail (including self-checkout / КСО), merchandiser phones, and smart-home panels: one blank OS image, a PC/mini-PC **hub**, and **QR enroll** that assigns role, apps, and config — nothing else.

---

## Decision summary

1. **One OS, blank by default** — after factory flash or PC install, the device does **not** know whether it is a club room, SCO lane, merchandiser handset, or home panel.
2. **Hub PC owns the business** — admin dashboard creates sites/rooms/lanes, binds IoT, hosts the only allowed `.plna` store for that site.
3. **Terminals enroll by QR** — language → Wi‑Fi → scan signed profile → auto-download apps + apply config.
4. **No random apps** — even store-written software is published only through the hub; devices refuse unsigned / off-list packages.
5. **Same Zero Trust rules on PC and tablet** — apps never own raw HW/net; only brokers + scoped capabilities.

What this is **not**: a general desktop, sideload playground, or “install like Windows then pick 40 packages.”

---

## What did not exist before (product differentiators)

| Typical kiosk / Android / Linux | PLNA |
|---------------------------------|------|
| Device image often ships full app suite “just in case” | **Blank** until enroll — saves RAM, storage, power ([system requirements](SYSTEM-REQUIREMENTS.md): Hub **4 GB / 64 GB** min) |
| Role baked at build or manual setup wizard (20+ screens) | **Short path**: language → network → QR |
| Apps from Play / apt / USB sticks | Apps only from **site hub** URLs in signed profile |
| Admin password printed in the box | **No factory club password** — owner sets PIN at first claim; separate **recovery QR** for PIN reset only |
| App talks GPIO/MQTT/camera directly | **Brokers only** (`gpiod`, `iotd`/`mqttd`, `camerad`, `usbd`, …) |
| One “smart” tablet tries to run the whole venue | **Hub + many thin room/lane terminals** with room-scoped caps |
| Custom SCO / club logic forked into the OS | Business UI in **`.plna`**; OS stays platform |

---

## Device classes

| Class | Hardware | Role after enroll |
|-------|----------|-------------------|
| **Hub** | Mini-PC / PC that can run PLNA | Club/Store/Home **dashboard**: rooms, devices, hours, QR mint, local `.plna` store |
| **Room / lane terminal** | Tablet, large SCO panel, wall panel | Bound to one space (e.g. VIP №12, SCO-03, floor-3) |
| **Handset** | Phone for merchandiser / host | Narrow role (planogram audit, floor walk) |

Hub may be installed from a factory/ISO-style PLNA image (same rules as tablets: RO system, signed apps, brokers). Terminals are typically factory-flashed phones/tablets/panels ([ADR-003](ADR-003-verified-boot-ab-images.md)).

---

## Identity and admin credentials

### First claim (hub or first admin device)

1. Factory leaves the device **unclaimed** (no site password in the image).
2. **Hub PC only** (`boards/generic-pc-hub`, profile `site.hub`): Wayland Hub OOBE — language (EN/RU) → network (Offline or preferred SSID via mediated `wifi_scan`) → hub name → **strong owner password** (8..32 mixed) → self-signed Ed25519 site-hub keys + enroll → sign-in → glass **Home** (clock + dock). Terminals/tablets stay blank-until-QR (no Hub OOBE).
3. Owner password is stored as HMAC-SHA-512 verifier (`owner_pin`); unlocks F2 System Setup, Hub Home lock, and kiosk-exit / policy screens. Re-claim is denied once enroll is present.

### Recovery (owner only)

- **Shamir 3-of-5** recovery shares (not Google Authenticator / TOTP). Master secret is 160-bit urandom; disk keeps only HMAC-SHA-512 of the master — never share material.
- At claim (and again after a successful PIN reset) the Hub shows **five** share QR/codes (`PLNA-RSHARE:1:i/5:…`). Owner must view all five before continue; each share is custody offline (print / password manager / sealed note) in **separate** places.
- **Any 3 distinct shares** reconstruct the master and reset owner PIN; 1–2 shares are useless. Duplicate indices / malformed bodies / HMAC mismatch → **fail closed** (recovery verifier stays).
- After successful reset the old shares are **burned**; Hub mints a **new** 3-of-5 set that must be saved again before unlock continues.
- PIN reset only — not daily enroll, not guest access. Not printed as a standing password on the device bezel.
- Operator runbook: [docs/RECOVERY-SHARES-CUSTODY.md](RECOVERY-SHARES-CUSTODY.md).

### Guests / cashiers / players

- Session login only (card, session PIN, QR from cashier) — **never** owner PIN.
- Cannot install/remove `.plna`, change Wi‑Fi, or exit kiosk unless policy + admin cap allow.

---

## Blank OS → enroll (mandatory path for terminals)

```
Factory / install PLNA (blank)
        ↓
Language → Wi‑Fi
        ↓
Scan enroll QR (from Hub)
        ↓
Verify signature + expiry + hashes
        ↓
Persist only allowed fields
        ↓
Download listed .plna from hub only
        ↓
Apply app_config → kiosk for that role
```

Until enroll succeeds, the device must not preload club/retail/home product apps “in case.”

### Enroll profile (conceptual)

Signed JSON (or equivalent) minted by the hub. Trust root = hub/site publisher keys in the device trust store (ceremony at claim / OEM). Example fields:

```json
{
  "device_role": "club.room",
  "site_id": "neon-arena",
  "scope": "vip-12",
  "room_name": "VIP №12",
  "persist": ["lang", "theme", "site_id", "scope"],
  "apps": [
    {
      "id": "com.plna.club.room",
      "version": "1.0.0",
      "url": "plna://hub/pkgs/com.plna.club.room-1.0.0.plna",
      "sha256": "…",
      "publisher": "neon-arena"
    }
  ],
  "app_config": {
    "com.plna.club.room": { "room_id": "vip-12" }
  },
  "caps": ["iot.room.vip-12", "session.room.vip-12"],
  "exp": 1735689600,
  "sig": "…"
}
```

The profile tells the device:

1. **What it is for** (`device_role` + `scope`)
2. **What to keep** locally (`persist`)
3. **Which apps to install** (`apps[]` — hub URLs only)
4. **How to configure them** (`app_config`)

Unsigned, expired, or hash-mismatched profiles are **rejected**. Re-enroll to another room **revokes** the previous scope and should remove apps not in the new list.

---

## Hub responsibilities (admin PC)

Product app (e.g. Club/Store Dashboard `.plna`), not the kernel:

- Create **rooms / floors / SCO lanes** (human names like «VIP №12»).
- Bind IoT: lights, HVAC, doors, PCs in that space → broker ids.
- Hold the **site package store** (upload signed `.plna`, including apps written by the store’s own developers).
- Mint **enroll QR** per device/scope via **securityd** `enroll.mint` (ipcd; apps never hold `site-hub.seed`). Default TTL **300s** (max 900); required one-time `nonce` + `enroll.consume` (or local `enroll.nonce.lock` with residual multi-device risk). Terminal TOFU: device Ed25519 at apply; Hub may bind `device_pub` on consume.
- Mint / show **owner recovery QR** separately.
- OTA awareness, hours of operation, who may exit kiosk.

Physical actuators still go through `iotd` / `gpiod` / `mqttd` / `usbd` with capabilities scoped to that room/lane ([ADR-007](ADR-007-ecosystem-capabilities.md)).

---

## Domain playbooks (same OS)

### Game Club

- Hub: map of rooms, PC seats, light/door scenes, session policy.
- Tablet after QR: terminal for **one** room — light/AC/door/PC session for that scope only.
- Guest launcher: allowed apps + Daemon orb; settings limited (lang/theme/volume if policy allows).

### Retail merchandiser

- Phone blank → QR → planogram / audit apps + floor scope.
- Camera/scan via `camerad` / `usbd`, not raw `/dev/video*`.

### Self-checkout (КСО)

- Large touch panel = same blank enroll path, role e.g. `retail.self_checkout`.
- Peripherals (barcode, scales, fiscal printer, card reader, presence sensor) via brokers/HAL adapters.
- Lane identity (SCO-03) and config come from the enroll profile + hub.

### Smart home / venue

- Hub or panel claim → zones; other panels enroll into a zone with scene apps only.

---

## OS vs `.plna` (what lives where)

| Concern | Lives in |
|---------|----------|
| Verified boot, RO system, cells, Landlock, caps | **OS** ([ADR-008](ADR-008-hard-core-security.md), [ADR-009](ADR-009-immutable-root-and-cells.md)) |
| Wi‑Fi, GPIO, MQTT, camera, USB fiscal/scale API | **Brokers + HAL** |
| Room names, hours, seat map, SCO cart UI, club themes for guests | **`.plna` apps + `datad` cells** |
| Which packages a blank device may fetch | **Signed enroll + hub store** (`packaged`) |

Writing a new store feature ≠ forking the OS. Store developers ship `.plna`; the hub is the only distribution point devices trust for that site.

---

## Display / drivers (large panels and SCO)

- **Universal for apps:** SDK + broker APIs (one way to print, scan, toggle a relay).
- **Not universal as one kernel driver for all SoCs:** each `boards/<name>` carries DT, display, touch, and HAL adapters.
- Prefer standard classes (HID scanner, USB printer, V4L2) when possible; proprietary scales/fiscal devices get a **narrow HAL adapter** behind `usbd`, never inside random apps.
- Large screen = board/factory image variant + same enroll UX — not a second OS product.

---

## First-boot vs guest UX (reference)

### Owner / hub (claim)

1. Language  
2. Timezone  
3. Set owner PIN  
4. Site identity (club / shop / home)  
5. Network  
6. (Hub) create rooms / upload `.plna` / mint enroll QR  

### Terminal (tablet, SCO, merch phone)

1. Language  
2. Wi‑Fi  
3. Enroll QR  
4. Auto apps + config → kiosk  

### Guest (after enroll)

- Role launcher only; no package install; no owner settings without PIN.

---

## Security non-negotiables (this ADR)

- Fail closed: bad signature / wrong audience / expired enroll → no role, no apps.
- Enroll QR ≠ recovery share QR (`PLNA-RSHARE` ≠ enroll payload).
- Caps after enroll are **scoped** (`iot.room.vip-12`, not whole-site GPIO by default).
- Guest cannot reach hub store URLs except through the already-approved package list applied at enroll/update.
- Custom store apps still require publisher signature + hub listing ([ADR-001](ADR-001-plna-os-architecture.md) Ed25519 install path); install verify is the shared `VerifySignedPackageDir` gate ([ADR-013](ADR-013-plna-store.md)).
- `plna-enroll apply` jails sysroot/cell/artifact paths (`PathUnderRoot` / `JoinUnder` / sealed absolute paths) and resolves `packaged` before `execv` — fail closed on traversal or odd argv.
- No “TODO allow” stubs; no sideload for demos on device images.

---

## Consequences

**Positive**

- Clear story for OEM, integrator, club owner, and store developer.
- Resource use scales with **assigned role**, not with every vertical baked into the image.
- Same security story for PC hub and thin terminals.
- SCO / club / merch / home share one enroll contract.

**Costs / follow-ups**

- Hub package store + QR mint UX: **Done** — `plna-stored` + `apps/hub_dashboard` mint/list/Fleet/Rooms via ipcd→`securityd` ([ADR-013](ADR-013-plna-store.md)); Hub `rooms.json` catalog persists scopes beyond presets; seat/floor maps remain `.plna` follow-up ([CHECKLIST-ENDURING.md](CHECKLIST-ENDURING.md)).
- Site key ceremony and **3-of-5 recovery share** custody: **Done** (runbook) — [RECOVERY-SHARES-CUSTODY.md](RECOVERY-SHARES-CUSTODY.md).
- Board enablement remains per panel/SoC; enroll does not remove HAL work.
- Enroll claim schema + command/role catalogs: **Done** — [`schemas/enroll.schema.json`](../schemas/enroll.schema.json), [ADR-012](ADR-012-platform-command-surface.md).
- Lost-**Hub** kill-switch: **Open** — device revoke exists; Hub-loss path does not ([ADR-014](ADR-014-revoke-epoch-trust.md)).

---

## Status relative to scaffold

| Piece | Today (repo, 2026-12-17) | This ADR |
|-------|--------------------------|----------|
| Brokers, `.plna`, kiosk shell, permissions | Working foundation (HAL/BSP still partial) | Remains foundation |
| Hub dashboard + QR enroll + blank-until-role | **Shipped** — Store [ADR-013](ADR-013-plna-store.md); OOBE lang→`wifi_connect_trusted`→enroll→**owner PIN**; Fleet `enroll.revoke`; Shamir 3-of-5 | **Normative** — keep behavior aligned |
| SCO / room / merch role packs | Examples + dashboard presets MVP | Roles named here are the target catalog |

Implementation may land incrementally; **behavior that contradicts blank-until-enroll or hub-only app distribution is a product bug**, not an optional mode on device images.
