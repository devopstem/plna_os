# PLNA OS — Enduring checklist (decade lens)

| Field | Value |
|-------|-------|
| **Status** | Living — **main day / audit checklist** — Security by **devopstem** |
| **Date** | 2026-12-17 |
| **Purpose** | Single source for **what must stay true** for 5–10 years on any board (phone, SCO, Hub PC, panel) and **why**. Not sprint tickets. |
| **Rule** | Prefer **fail closed**. No security theatre. Cite ADR / code when ticking. Stub / pause language in ADRs must match this file. |

Use this for day planning and audits. A row is **Done** only when true on the **device image path**, not merely “works in demo with `PLNA_DEMO=1`”.

Legend: `[x]` done on current main · `[~]` partial / honest scaffold · `[ ]` open (see **Why**) · `[!]` never skip

---

## 0. North star (never obsolete)

- [!] One **blank** OS image; role comes from **Hub enroll**, not factory app soup ([ADR-011](ADR-011-hub-enroll-blank-device.md))
- [!] Apps **never** own raw HW/net — only brokers + capabilities ([ADR-008](ADR-008-hard-core-security.md))
- [!] Business UI lives in signed **`.plna`**; OS stays the platform
- [!] **Fail closed** > fail open; demo flags never default-on in production paths
- [!] Honest docs: stub ≠ shipped ([SECURITY.md](../SECURITY.md))

---

## 1. Boot / kernel / TCB

- [~] Verified boot + A/B / dm-verity story documented ([ADR-003](ADR-003-verified-boot-ab-images.md)) — **host `mkimage` stubs until BSP**
- [ ] Real BSP: signed boot chain, rollback protection, anti-rollback indexes
- [ ] Immutable system partition + measured/known root hash in field
- [!] No asm cosplay / fake TPM that claims attestation ([ADR-008](ADR-008-hard-core-security.md))
- [~] TPM / seal path: software stub allowed only if labeled stub — never “attested” in UI
- [ ] Kernel lockdown / lockdown-compatible userspace assumptions written per board
- [!] Small TCB: crypto, ipcd, spawn, brokers — not “everything in one binary”

---

## 2. Identity, claim, recovery

- [x] Hub claim: owner PIN (HMAC-SHA-512+), no factory club password ([ADR-011](ADR-011-hub-enroll-blank-device.md))
- [x] Re-claim denied once enroll present
- [x] Recovery **Shamir 3-of-5** shares / QR for PIN reset only (not daily login); strict combine+HMAC; burn+remint ([RECOVERY-SHARES-CUSTODY.md](RECOVERY-SHARES-CUSTODY.md))
- [x] Claimed Hub Home **starts locked**; missing `owner_pin.json` after claim ≠ unlock
- [x] Guests/cashiers never get owner PIN surface
- [ ] Hardware-backed key store for site-hub seed on production Hub boards — **Why:** stolen Hub disk must not yield the site signing seed
- [x] Device revoke CRL via Hub dashboard Fleet + `enroll.revoke` + headless `--revoke` ([ADR-014](ADR-014-revoke-epoch-trust.md)) — **Why:** kill a stolen terminal without factory-reset theatre
- [x] Lost-**Hub** Step 1: signed `site_enroll_epoch` + mint embed + terminal watermark + `enroll.bump_site_epoch` ([ADR-014](ADR-014-revoke-epoch-trust.md)) — **Why:** invalidate old mints after trusted bump; **not** seed retirement
- [x] Lost-**Hub** Step 1b: Hub `GET /v1/site_epoch` + `netd` preflight/`ApplyLanSiteEnrollEpoch` under `enroll.hub.pub` ([ADR-013](ADR-013-plna-store.md), [ADR-014](ADR-014-revoke-epoch-trust.md)) — **Why:** raise terminal watermark on next Hub contact without re-mint
- [x] Lost-**Hub** Step 2: recovery-gated hub key rotation + LAN `hub_rotate` format 2 (`recovery_sig` + `enroll.recovery.pub`; announce after keys) ([ADR-014](ADR-014-revoke-epoch-trust.md)) — **Why:** thief with `site-hub.seed` alone cannot forge rotate; terminals adopt `new_hub_pub` only under recovery proof
- [x] HW-ROOT `site-hub.seed`: unseal-only load + shred plaintext after HW seal ([ADR-014](ADR-014-revoke-epoch-trust.md)) — **Why:** stolen disk must not yield Hub signing key when TPM seal is real
- [x] Persisted enroll re-verified (sig + hub pub) before trusting caps (ipcd gate for IOT/GPIO/SESSION; brokers still Enforce*)
- [x] Enroll mint mediated: dashboard → ipcd → securityd (no app `site-hub.seed`); short TTL + one-time nonce + consume/local lock; terminal device TOFU pub on apply

---

## 3. Zero Trust IPC & brokers

- [x] Capability tokens: HMAC-SHA-512+; constant-time compare; no `strcmp` on MACs
- [x] `ipcd`: method → permission map; audience (`aud`) must match
- [x] Brokers: peer allowlist + gateway HMAC; scaffold secret denied unless `PLNA_DEMO=1`
- [x] Spawn scrubs `PLNA_IPC_SECRET` / demo allow-envs from child
- [!] Every new broker method: permission + enroll/cap check where device-scoped
- [x] IoT actuators: enroll **required** + explicit `iot.*` cap (same bar as session)
- [ ] End-to-end audit log of deny reasons (privacy-preserving, no secret echo) — **Why:** ops can prove *why* a call failed without leaking caps/paths
- [ ] Rate-limit / abuse budgets on mint, enroll, Store ingest — **Why:** stop mint/QR/catalog DoS from a compromised seat

---

## 4. Sandbox / cells / Landlock

- [x] Apps: Landlock allow `run/plna-app-ipc` only for IPC socks ([ADR-009](ADR-009-immutable-root-and-cells.md))
- [x] Reject manifest `filesystem_rules` under platform cells: `run/plna-ipc`, `data/system`, `data/hub/keys`, `data/hub-store`
- [x] `--no-landlock` / no-Landlock kernel → require `PLNA_DEMO=1`
- [x] All `--no-seccomp` / `--no-namespaces` / `--no-pid-ns` / `--no-net-ns` → `PLNA_DEMO=1` (same gate)
- [x] Field (`device_mode` / `--require-boot-ok` / `PLNA_REQUIRE_BOOT_OK`): Landlock+seccomp+ns **mandatory**; `--no-*` and spawn-override DENIED even with `PLNA_DEMO=1`
- [~] Namespaces + seccomp profiles on spawn path
- [~] Production: Landlock mandatory on field stamps (runtime); compile-out of demo continue for A/B images still open
- [ ] App data cells `noexec`; package root RO enforced on device mounts
- [!] Install path never widens Landlock via unsigned / hash-mismatched `.plna`

---

## 5. Network / “Internet”

- [x] Apps: no raw `socket`/`connect`/`bind` to the Internet from `apps/`
- [x] `netd`: resolve-then-filter (loopback, link-local, RFC1918 policy, mapped, ULA)
- [~] Hub Store TLS **loopback default**; LAN bind opt-in (document forever)
- [x] Wi‑Fi: scan + associate mediated via `netd` → `nmcli` (trusted allowlist; no app raw net). No-NM hosts: DENIED unless `PLNA_DEMO=1` stub-demo
- [ ] Field images: strip Wi‑Fi stub-demo path entirely (NM required) — **Why:** no `PLNA_DEMO` associate path on shipping ROMs
- [ ] Captive-portal / offline-first policy per vertical (club / retail / home) — **Why:** venue day must work without “open any HTTPS”
- [x] Certificate / pin story for Hub LAN Store in field (claim TLS + signed `tls_pin_sha256`; LAN via `PLNA_HUB_LISTEN_ADDR`)
- [!] Never teach apps “just open HTTPS” — always brokered `netd` / Store

---

## 6. Packages / Store / updates

- [x] Signed `.plna` only; publisher keys; catalog resign with hub seed ([ADR-013](ADR-013-plna-store.md))
- [x] Multi-step Store gates (layout→manifest→permissions→abi→publisher→crypto→integrity); `verify_local` IPC
- [x] One C++ install verify gate (`plna_manifest::VerifySignedPackageDir`) for `packaged` + OOBE — no parallel verifier story
- [x] Persisted enroll re-verified at ipcd for IOT/GPIO/SESSION before forward
- [x] Hub LAN Store: claim TLS + pin in signed enroll; store port 8743
- [x] Headless Store errors: allowlisted literals only (no log injection / path echo)
- [~] `updated` / OTA: **host scaffold** until BSP ([ADR-003](ADR-003-verified-boot-ab-images.md)) — not a shipping flash path
- [ ] Field OTA: signed payloads, A/B, automatic rollback on boot failure — **Why:** recover from bad update without truck roll
- [ ] Hub catalog: multi-publisher policy + key rotation runbook — **Why:** lose one publisher key without re-imaging the site
- [ ] `sync_remote` / multi-Hub catalog — **Why:** one site catalog story across Hub peers ([ADR-013](ADR-013-plna-store.md) follow-on)
- [!] Unsigned / hash mismatch → **DENIED** on device images (no silent allow)

---

## 7. Data / privacy / SQL

- [x] `datad`: deny-by-default SQL (`TrimSql` / `IsSqlAllowed`); ATTACH/PRAGMA banned
- [x] Session control: enroll + `session.*` caps (fail closed)
- [x] Factory-reset wipe matrix: enroll/PIN/keys/hub-store/mints/apps/Wi‑Fi/sessions/datad/staging (verify-gone)
- [~] Per-scope retention policies beyond Danger Zone (future verticals)
- [ ] No PII in logs; status strings allowlisted or scrubbed
- [!] Factory reset returns to blank/OOBE; no leftover site secrets outside wiped cells

---

## 8. UI / UX (honest product surface)

- [x] Short path: language → network → QR / Hub claim ([ADR-011](ADR-011-hub-enroll-blank-device.md), [ADR-004](ADR-004-ui-stack-glass-wayland.md))
- [x] Power / battery UI: no fake reboot buttons; stub battery not sold as truth
- [x] Hub Home: lock gates Store / Launchpad / Devices
- [x] Hub Home chrome: hub_name hero + dock hover/labels + Launchpad/Devices polish
- [x] Dashboard Fleet pane: TOFU bindings + `enroll.revoke` kill-switch (not live telemetry — honest)
- [x] Richer rooms / lane UI beyond enroll presets MVP — Hub `rooms.json` + dashboard Rooms pane (add/mint/delete catalog; not seat map) — **Why:** operators persist room/lane inventory, not only one-shot QR presets
- [ ] Network UX: only show actions that brokers can actually perform (no dead “Connect” lies once stub-demo removed)
- [ ] Accessibility: large type / contrast for SCO and club floor (policy, not theme chrome) — **Why:** floor staff must read kiosk under glare
- [ ] EN/RU (and future locales) without embedding business copy in the OS — **Why:** vertical copy stays in `.plna`, not the image
- [!] Never show “Secure / Attested / TPM OK” unless the hardware path is real

---

## 9. Supply chain / CI (bots are TCB)

- [x] GitHub Actions CI + CodeQL + Sonar Quality Gate (`sonar.qualitygate.wait=true`)
- [x] Gitleaks / no secrets in tree; voice weights not committed
- [x] Static gates: spawn override hard-codes, raw allow smells ([CI-CD-QUALITY-GATES](CI-CD-QUALITY-GATES.md))
- [x] Rust Store workspace (`plna-stored` / `plna-store-core`) in GA CI (`scripts/ci_rust_store.sh`)
- [ ] Reproducible builds / SBOM for release artifacts — **Why:** auditors can match binary ↔ source
- [ ] Signed release tags + provenance for factory images — **Why:** factory flash must prove which tree built the image
- [!] Fix-only policy: never ship exploit PoCs in-tree

---

## 10. Ops / devices / decade portability

- [x] Device classes: Hub / room-lane / handset — same OS rules ([ADR-011](ADR-011-hub-enroll-blank-device.md))
- [ ] Board profiles: every new SoC reuses enroll + brokers; no per-OEM trust bypass — **Why:** portability without a trust fork per OEM
- [ ] Offline-first club/retail day: Hub reachable on LAN without cloud dependency — **Why:** venue survives WAN outage
- [x] Lost device: wipe + revoke enroll (signed device_pub CRL + terminal wipe-on-fetch); Hub refuse revoked pub ([ADR-014](ADR-014-revoke-epoch-trust.md))
- [x] `.plna` anti-rollback: `min_security_epoch` + `data/system/security_epoch.json` watermark
- [x] TPM trust_level honest: `HW-ROOT` / `DEGRADED` / `NO-HW-ROOT` (no stub-as-hardware)
- [ ] Time sync story (enroll `exp` is meaningless if clock is attacker-controlled) — **Why:** enroll TTL/CRL time must not be attacker-set
- [!] Vertical forks stay in `.plna` + enroll — **not** forked OS trees

---

## Status board (2026-12-18) — v0.22.0 + Step 2 harden

Honest stub / pause map (docs vs tree). **Still stubs (keep saying so):** BSP/`mkimage`/`updated`, Cairo≠device UI, voice engines off, iotd catalog-stub actuators, TPM software seal on boards without tpm2-tss, Wi‑Fi stub-demo without NM, Store TLS loopback default. **No longer stubs (docs fixed):** Hub Store + QR mint, Fleet/`enroll.revoke`, Hub LAN TLS pin, `wifi_connect_trusted` via `nmcli`, Shamir 3-of-5, shared `.plna` verify gate, lost-Hub site epoch + key rotate (format 2 / recovery_sig), HW-ROOT seed shred, Hub rooms catalog.

### Done (v0.22.0 / PR #14 + Step 2 harden)

| # | What | Why it mattered | Evidence |
|---|------|-----------------|----------|
| 1 | Trusted Wi‑Fi associate | Apps must not own raw Wi‑Fi | `netd` `wifi_connect_trusted` → `nmcli`; stub-demo only if no NM + `PLNA_DEMO=1` |
| 2 | Store multi-step gates | Unsigned / bad ABI never installs | layout→…→integrity + `verify_local` |
| 3 | One C++ `.plna` verify | No parallel verifier story | `VerifySignedPackageDir` packaged+OOBE |
| 4 | Field Landlock mandatory | Demo strips ≠ shipping ROM | field gate; all `--no-*` → DEMO (field still DENY) |
| 5 | Rust Store in CI | Store is TCB | `ci_rust_store.sh` + toolchain **1.88.0** |
| 6 | Factory-reset wipe matrix | Blank device after unenroll | WipeSiteCell + verify-gone |
| 7 | Hub LAN Store TLS + pin | Terminals pin the site Hub | `EnsureHubTls` / `tls_pin_sha256`; port **8743** |
| 8 | ipcd enroll re-verify | Stale enroll ≠ live caps | IOT/GPIO/SESSION before forward |
| 9 | Dashboard QR + presets | Room/lane enroll without seed in app | `hub_dashboard` → ipcd → securityd |
| 10 | Fleet device revoke | Kill stolen terminal | `enroll.revoke` + `--revoke` ([ADR-014](ADR-014-revoke-epoch-trust.md)) |
| 11 | Anti-rollback + honest TPM | No CVE re-land / no fake HW | epoch watermark; `trust_level` |
| 12 | Shamir 3-of-5 recovery | PIN reset without daily share login | claim shares + custody runbook |
| 13 | Lost-Hub site epoch + rotate | Mass mint kill + retire stolen Hub seed | Steps 1/1b/2 ([ADR-014](ADR-014-revoke-epoch-trust.md)); `--rotate-hub-keys` |
| 14 | Hub rooms catalog | Inventory scopes for mint/UI | `rooms.json` + `enroll.rooms_*` + Rooms pane |
| 15 | Rotate format 2 + recovery_sig | Seed-only forge of LAN rotate DENIED | `recovery.pub` / `hub_recovery_pub` / announce-after-keys |
| 16 | HW-ROOT site-hub seed | Stolen disk ≠ Hub signing key when TPM real | unseal-only `LoadHubSeed`; shred after HW seal |

### Still open (next cuts) — what + why

| Pri | What | Why | Where |
|-----|------|-----|-------|
| Med | Seat / lane live map UI | Rooms catalog ≠ live occupancy | §8 |
| Med | `sync_remote` / multi-Hub catalog | One catalog across Hub peers without USB sneakernet | §6 / ADR-013 |
| Med | Rate-limit mint / enroll / Store | Abuse budget on QR/mint/catalog | §3 |
| Med | Strip Wi‑Fi stub-demo on field images | Shipping ROM must require NM; no demo associate | §5 |
| Med | Audit log of deny reasons | Ops forensics without secret echo | §3 |
| Low | Reproducible builds / SBOM / signed tags | Factory + auditor provenance | §9 |
| Low | Real BSP boot / A/B / dm-verity | Host `mkimage` stubs are not a flash path | §1 |
| — | `rust-toolchain` → 1.120 | **Closed** — CI failed; stay **1.88.0** | CI |
| — | `actions/cache` → v6 | **Taken** in v0.21.0 | CI |

Next recommended day cut: seat/lane live map UI, or rate-limit mint/enroll. Operator rotate path: `hub-dashboard --rotate-hub-keys` (3 Shamir shares on stdin → securityd; format 2 + recovery_sig).

---

## How to use this file

1. Day start: skim §0 + **Status board → Still open** — pick one row (What + Why).
2. Before merge: tick only with **evidence** (test, ADR, CI). If you close a stub, update this board **and** any ADR/README/`SECURITY.md` that still calls it a stub.
3. Yearly: re-read `[~]` rows; demote hype; promote BSP reality.
4. New vertical (hotel, education, …): add **no** new OS trust bypass — only enroll role + `.plna`.
