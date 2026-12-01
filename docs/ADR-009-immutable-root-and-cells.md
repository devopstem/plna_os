# ADR-009: Immutable Root & Isolated RW Cells

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-12-01 |
| **Author** | Security by devopstem |
| **Depends on** | [ADR-003](ADR-003-verified-boot-ab-images.md), [ADR-008](ADR-008-hard-core-security.md) |

---

## Context

Attackers who reach root still win if `/system` is writable. Temptation: invent “blockchain cells”, “random matrix triangles”, or multi-node consensus **on a single phone**. That is security theatre (ADR-008) — one kernel, one unlocked bootloader, one physical attacker.

## Decision

### 1. System slots are read-only + integrity-backed

On device images (ADR-003):

| Mount | Flags | Integrity |
|-------|-------|-----------|
| `/system`, `/plna`, `/vendor` | `ro,nodev,nosuid` (+ `noexec` where no native code lives) | **dm-verity** hashtree rooted in vbmeta |
| `/data` | `rw,nodev,nosuid` | fscrypt; **not** a place to run unsigned code |
| App package tree (`.plna` / SquashFS) | bind `ro,nodev,nosuid` | Ed25519 package signature |

Host scaffold approximates this with bind-remounts inside the app mount namespace and a SHA-512 RO manifest under `security/attest/` — **not** a substitute for dm-verity.

### 2. Writable “cells” (not blockchain)

Isolation is **namespace + Landlock + mount flags + IPC mediation**, not consensus:

| Cell | Writable? | Exec? | Who |
|------|-----------|-------|-----|
| `/data/apps/<pkg>` | yes | **no** (`noexec`) | one app |
| `/data/system` | yes (brokers/init) | **no** | platform |
| `/tmp` | yes | **no** when remounted in app ns | ephemeral |
| `run/plna-ipc` | sockets | n/a | brokers only |
| `run/plna-app-ipc` | sockets | n/a | apps → ipcd only |

Code runs from signed RO package roots; data cells store state only. Dropping malware into `/data` must not yield a runnable image without a signed `.plna` install path.

### 3. Explicitly rejected

- Device-local “Bitcoin / consensus cells” — no peer set; adds complexity, zero TCB reduction.
- Random / obfuscated “matrix” layouts — obscurity, not a trust boundary.
- Claiming root cannot harm an unlocked bootloader device — false; lock the BL + verity instead.

### 4. What root still can / cannot (honest)

| Scenario | Outcome |
|----------|---------|
| Root + **locked** BL + intact dm-verity | Cannot persistently rewrite `/system`/`/plna` without failing verity / AVB |
| Root + writable `/data` | Can trash app state; cannot silently replace OS slots |
| Unlocked BL / custom vbmeta | Attacker owns the device — out of OS scope |
| Compromised broker with HW access | Bad; keep brokers small + capability-gated (ADR-007/008) |

## Scaffold enforcement (this tree)

- `SetupAppMounts`: package RO; **data cell** `nodev,nosuid,noexec`; soft RO bind for `system/` + `plna/` when present.
- `plna-init` writes `data/system/mount_policy.json` and `security/attest/ro_manifest.*`.
- Selfcheck (`require_assets`): `mount_policy` + `ro_manifest` must verify.

## Consequences

**Positive:** clear story for retail/kiosk — OS immutable, apps in cells, no theatre.  
**Cost:** real factory images still need AVB/dm-verity wiring (ADR-003 remaining work).
