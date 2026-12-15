# PLNA OS — Enduring checklist (decade lens)

| Field | Value |
|-------|-------|
| **Status** | Living — Security by **devopstem** |
| **Date** | 2026-12-15 |
| **Purpose** | Items that stay valuable in **5–10 years** on any board (phone, SCO, Hub PC, panel). Not sprint tickets. |
| **Rule** | Prefer **fail closed**. No security theatre. Cite ADR / code when ticking. |

Use this for day planning and audits. A row is **Done** only when true on the **device image path**, not merely “works in demo with `PLNA_DEMO=1`”.

Legend: `[x]` satisfied on current main (scaffold honesty noted) · `[~]` partial / scaffold · `[ ]` open · `[!]` never skip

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
- [ ] Hardware-backed key store for site-hub seed on production Hub boards
- [~] Device revoke CRL via Hub dashboard Fleet + `enroll.revoke` (ADR-014); lost **Hub** kill-switch still open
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
- [ ] End-to-end audit log of deny reasons (privacy-preserving, no secret echo)
- [ ] Rate-limit / abuse budgets on mint, enroll, Store ingest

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
- [ ] Field images: strip Wi‑Fi stub-demo path entirely (NM required)
- [ ] Captive-portal / offline-first policy per vertical (club / retail / home)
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
- [~] `updated` / OTA: scaffold until BSP ([ADR-003](ADR-003-verified-boot-ab-images.md))
- [ ] Field OTA: signed payloads, A/B, automatic rollback on boot failure
- [ ] Hub catalog: multi-publisher policy + key rotation runbook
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
- [x] Hub Home chrome: hub_name hero + dock hover/labels + Launchpad/Devices polish (no fake fleet)
- [ ] Network UX: only show actions that brokers can actually perform (no dead “Connect” lies once stub removed)
- [ ] Accessibility: large type / contrast for SCO and club floor (policy, not theme chrome)
- [ ] EN/RU (and future locales) without embedding business copy in the OS
- [!] Never show “Secure / Attested / TPM OK” unless the hardware path is real

---

## 9. Supply chain / CI (bots are TCB)

- [x] GitHub Actions CI + CodeQL + Sonar Quality Gate (`sonar.qualitygate.wait=true`)
- [x] Gitleaks / no secrets in tree; voice weights not committed
- [x] Static gates: spawn override hard-codes, raw allow smells ([CI-CD-QUALITY-GATES](CI-CD-QUALITY-GATES.md))
- [x] Rust Store workspace (`plna-stored` / `plna-store-core`) in GA CI (`scripts/ci_rust_store.sh`)
- [ ] Reproducible builds / SBOM for release artifacts
- [ ] Signed release tags + provenance for factory images
- [!] Fix-only policy: never ship exploit PoCs in-tree

---

## 10. Ops / devices / decade portability

- [x] Device classes: Hub / room-lane / handset — same OS rules ([ADR-011](ADR-011-hub-enroll-blank-device.md))
- [ ] Board profiles: every new SoC reuses enroll + brokers; no per-OEM trust bypass
- [ ] Offline-first club/retail day: Hub reachable on LAN without cloud dependency
- [x] Lost device: wipe + revoke enroll (signed device_pub CRL + terminal wipe-on-fetch); Hub refuse revoked pub ([ADR-014](ADR-014-revoke-epoch-trust.md))
- [x] `.plna` anti-rollback: `min_security_epoch` + `data/system/security_epoch.json` watermark
- [x] TPM trust_level honest: `HW-ROOT` / `DEGRADED` / `NO-HW-ROOT` (no stub-as-hardware)
- [ ] Time sync story (enroll `exp` is meaningless if clock is attacker-controlled)
- [!] Vertical forks stay in `.plna` + enroll — **not** forked OS trees

---

## Status board (2026-12-15) — v0.21.0

### Done on main (evidence in tree / CI)

| # | Item | Evidence |
|---|------|----------|
| 1 | `wifi_connect_trusted` via `netd`/`nmcli` | stub-demo only with `PLNA_DEMO=1` |
| 2 | Store multi-step gates + `verify_local` | layout→…→integrity |
| 3 | Shared C++ `.plna` verify | `VerifySignedPackageDir` for packaged+OOBE |
| 4 | Landlock mandatory on field images | runtime field gate; all `--no-*` → DEMO |
| 5 | Rust `plna-stored` in CI | `ci_rust_store.sh` + toolchain **1.88.0** |
| 6 | Factory-reset / unenroll wipe matrix | WipeSiteCell + verify-gone |
| 7 | Hub LAN Store TLS + pin | claim `EnsureHubTls` / `tls_pin_sha256`; port **8743** |
| 8 | ipcd enroll re-verify | IOT/GPIO/SESSION before forward |
| 9 | Dashboard enroll QR + presets | room/lane roles |
| 10 | Hub Fleet revoke | `enroll.revoke` + headless `--revoke` |
| 11 | Device revoke CRL + anti-rollback + honest TPM | ADR-014 / epoch watermark |
| 12 | Shamir 3-of-5 recovery | claim shares; custody runbook |

### Still open (next cuts)

| Priority | Item | Notes |
|----------|------|-------|
| High | Lost-**Hub** kill-switch | Device revoke exists; Hub-loss path still open (§2) |
| High | Richer rooms / lane UI | presets MVP only |
| Med | `sync_remote` / multi-Hub catalog | ADR-013 follow-on |
| Med | Rate-limit mint / enroll / Store ingest | §3 |
| Med | Field images: strip Wi‑Fi stub-demo entirely | NM required (§5) |
| Med | Audit log of deny reasons (no secret echo) | §3 |
| Low | Reproducible builds / SBOM / signed release tags | §9 |
| Low | Real BSP boot / A/B / dm-verity | §1 host stubs until board |
| — | Dependabot `rust-toolchain` → 1.120 | **Closed** — CI failed; stay on **1.88.0** |
| — | Dependabot `actions/cache` → v6 | **Taken** in v0.21.0 CI |

Next recommended day cut: lost-Hub kill-switch **or** rooms UI polish (pick one).

---

## How to use this file

1. Day start: skim §0 and §Today’s cut — pick one row.
2. Before merge: tick only with **evidence** (test, ADR, CI).
3. Yearly: re-read `[~]` rows; demote hype; promote BSP reality.
4. New vertical (hotel, education, …): add **no** new OS trust bypass — only enroll role + `.plna`.
