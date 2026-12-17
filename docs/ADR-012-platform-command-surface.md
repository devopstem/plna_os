# ADR-012: Platform command surface & multi-decade domains

| Field | Value |
|-------|-------|
| **Status** | Accepted (Foundation Contract) |
| **Date** | 2026-12-03 |
| **Author** | Security by **devopstem** |
| **Depends on** | [ADR-007](ADR-007-ecosystem-capabilities.md), [ADR-010](ADR-010-offline-voice-ai.md), [ADR-011](ADR-011-hub-enroll-blank-device.md) |

---

## Context

PLNA must stay coherent for **many device classes and verticals** (club, retail, SCO, smart venue, and domains added over 10–15 years) without renaming IPC every product cycle.

Today voice rules already emit ad-hoc ids like `plna.intent.club.light.set`. Without a frozen **command surface**, each app and LLM prompt will invent synonyms (`light.on`, `lamp.toggle`, `gpio.3=1`) and security review becomes guesswork.

---

## Decision

1. **One OS, many domains** — domains are catalog labels, not forks of the OS.
2. **Three stable id spaces** (never mixed):
   - **Commands** — what brokers execute (`plna.cmd.*`)
   - **Intents** — what Daemon/NLU may emit (`plna.intent.*`) → must map to a command or UI-only action
   - **Roles** — what a blank device becomes after enroll (`device_role`)
3. **Catalogs in `schemas/` are the source of truth** — code and prompts may lag; CI checks catalogs parse and cross-link.
4. **Prefer venue-neutral command names** (`iot.light.set`, not `club.light.set`). Vertical flavor lives in **roles**, **enroll scope**, and optional intent aliases.
5. **New vertical in year 10** = new domain + roles + maybe intents; **commands stay**. Do not add `plna.cmd.shopify.*` into the OS.

Machine-readable:

| File | Purpose |
|------|---------|
| [`schemas/commands.catalog.json`](../schemas/commands.catalog.json) | Broker commands (light, door, HVAC, scan, …) |
| [`schemas/intents.catalog.json`](../schemas/intents.catalog.json) | Allowlisted voice/UI intents → command |
| [`schemas/device_roles.catalog.json`](../schemas/device_roles.catalog.json) | Enroll roles + form factors |
| [`schemas/enroll.schema.json`](../schemas/enroll.schema.json) | Signed blank-device profile ([ADR-011](ADR-011-hub-enroll-blank-device.md)) |
| [`schemas/capabilities.catalog.json`](../schemas/capabilities.catalog.json) | Permissions / brokers / HAL |

---

## Naming rules (freeze)

```
plna.cmd.<area>.<object>.<verb>     # brokers only
plna.intent.<area>.<object>.<verb>  # aid / voiced only
```

- `area`: `iot` | `session` | `retail` | `system` | `media` | `packaged` | …
- Verbs: `set` | `get` | `lock` | `unlock` | `open` | `close` | `start` | `stop` | `print` | `scan`
- **Forbidden in any id:** `apt`, `shell`, `root`, `exec`, `bash`, raw path to `/dev`
- Low-level GPIO remains `plna.cmd.gpio.write` with `GPIO_CONTROL` — product apps should prefer `iot.*`

Intent → command is mandatory for actuator intents. UI-only intents (`system.help`) set `"command": null`.

---

## Domains (extensible list)

Initial + reserved for growth (add rows; do not rename old ones):

| Domain id | Examples |
|-----------|----------|
| `game_club` | Room tablets, seat sessions, relays |
| `retail` | Merchandiser, planogram, POS |
| `retail_sco` | Self-checkout lanes |
| `smart_home` | Zones, scenes, HVAC |
| `hospitality` | Hotel panel, room service kiosk |
| `education` | Lab / classroom kiosk |
| `logistics` | Dock / warehouse terminal |
| `enterprise_kiosk` | Generic locked business panel |

Apps declare domains they serve; brokers do not care about marketing names.

---

## Board vs command surface

| Board image | Installer | Commands available |
|-------------|-----------|-------------------|
| `generic-phone` / panel | `plna-factory-*.zip` | Same `plna.cmd.*` catalog; HAL may stub |
| `generic-pc-hub` | PC ISO / img (target) | Same catalog; hub roles use more session/packaged cmds |

Missing HAL ⇒ command returns structured error — **id stays valid**.

---

## Implementation phases

| Phase | Work |
|-------|------|
| **P0 (this ADR)** | Catalogs + enroll schema + `generic-pc-hub` board stub + CI validate — **Done** |
| **P1** | `iotd`/`gpiod` + `plna_catalog` accept only catalogued commands; reject unknown — **Done** (actuators still **catalog-stub** / HAL; real relays = Hardware deep) |
| **P2** | `aid` IntentAllowed = catalog-only; LLM GBNF from builtins — **Done** |
| **P3** | Enroll validate/expiry/draft + Ed25519 + `plna-enroll` mint/verify/apply — **Done** |
| **P3b** | Enroll `apps[]` → hub-store resolve + sha256(`content.sqfs`) + `packaged install` — **Done** |

---

## Consequences

**Positive:** one vocabulary for light/door/HVAC across club, home, hotel in 2035; voice and apps cannot drift; blank-device enroll stays domain-agnostic.

**Costs:** adding a command is a catalog + permission review, not a silent string in one app.

**Non-goals:** embedding vendor DIY protocols as `plna.cmd.*`; per-customer forks of command ids.
