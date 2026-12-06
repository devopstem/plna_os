# ADR-008: Hard Core Security Requirements

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-11-29 |
| **Author** | Security by devopstem |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md), [ADR-003](ADR-003-verified-boot-ab-images.md), [ADR-007](ADR-007-ecosystem-capabilities.md) |
| **Also** | Root [SECURITY.md](../SECURITY.md) — supported versions, vuln reporting, scaffold honesty |

---

## Context

PLNA OS must be a **closed, specialized platform** (Apple-like control plane): default apps come **after** a hard core. Temptation: rewrite everything in assembly «so smart hackers cannot break it».

That is cargo-cult. Attackers break **wrong trust boundaries**, not «readable C++». A full OS in asm is unmaintainable and still loses to a bad IPC design.

---

## Decision

### 1. Language policy (strict)

| Layer | Language | Asm |
|-------|----------|-----|
| Kernel patches / boot stubs | C (+ tiny asm where ABI requires) | **Allowed** (entry, barriers) |
| Crypto constant-time helpers | C/C++ or audited asm snippets | **Allowed**, tiny, reviewed |
| System daemons (`ipcd`, `securityd`, brokers) | **C++20** | **Forbidden** as default |
| Apps (`.plna`) | C++ / Kotlin on ART | No inline asm in app policy |

**Rule:** security comes from **small TCB + mediation + verified boot + MAC + capabilities**, not from obscurity of machine code.

### 2. Hard-core invariants (must never break)

1. Apps **never** open raw sockets, `/dev`, V4L2, GPIO, mic, MQTT — only brokers + caps.
2. Every IPC call: identity + capability + permission ∩ device policy.
3. OEM-restricted permissions (`VOICE_RAW`, `SYSTEM_ALERT`, `NETWORK_ADMIN`, `KIOSK_EXIT`, `GPIO_CONTROL` on non-club profiles) require explicit OEM mint flag — default **deny**.
4. Signed `.plna` only; unsigned install refused on device images (scaffold may use dev keys).
5. Verified boot + dm-verity (ADR-003); failed integrity → no boot / rollback.
6. Kiosk devices: no sideload, no desktop escape without `KIOSK_EXIT`.
7. Daemons run with Landlock + seccomp denylist (`PLNA_STRICT`); apps tighter later.
8. No `system("shell…")` in production brokers (NovaLink-style rejected).
9. Secrets: TPM when present; never world-readable key files on device images.
10. Default apps **blocked** until core selfcheck passes. `plna-init --strict` / `--device` fail closed. On device (`--device` or marker `data/system/device_mode`) `plna-spawn` refuses launch unless `run/plna-init.boot` contains `selfcheck=pass`. Host scaffold without that marker still launches.

### 3. Anti-tamper / anti-debug (core)

Implemented in `libplna_harden` + `securityd`:

- `PR_SET_NO_NEW_PRIVS` expectation for sandboxed children
- Tracer / `PTRACE` hostility via seccomp deny + selfcheck
- Process integrity snapshot (exe path, uid, key socket presence)
- Restricted-permission registry

Not theatre: no fake «polymorphic asm packer» for daemons.

### 4. Order of work

```
Hard core (this ADR)  →  SDK freeze  →  first default .plna (Planogram)
                      ↘ never reverse
```

---

## Consequences

**Positive:** clear bar for contributors; stops asm cosplay; aligns with Apple-style platform control.

**Costs:** real work is policy, brokers, verity, TPM — not rewriting `netd` in GAS.

## Follow-ups

| Item | Status |
|------|--------|
| `plna-init` runs `RunSelfCheck`. `--strict` and `--device` fail closed. Stamp `run/plna-init.boot` records `selfcheck=pass\|fail`, `mode=host\|device`, `strict=0\|1`. `--device` writes `data/system/device_mode`; a host boot removes that marker. | **Done** |
| `plna-spawn` refuses launch when `PLNA_REQUIRE_BOOT_OK=1`, `--require-boot-ok`, or `data/system/device_mode` is present unless the stamp says `selfcheck=pass` (and not `selfcheck=fail`). | **Done** |
| Host scaffold without the marker and without the flag still launches, so `bootstrap_demo.sh` keeps working. Non-strict init continues after a soft selfcheck failure and records `selfcheck=fail`. | **Done** |
| Selfcheck gates: hierarchy (`run/plna-ipc` + `run/plna-app-ipc` + `data/system`), `app_ipc_isolated` (distinct inodes), theme + publisher keys + kiosk policy + `security/attest` when `require_assets`, Landlock ABI via `landlock_create_ruleset` (hard when `require_assets`, soft otherwise), `boot_contract` (existing `selfcheck=fail` fails `require_assets`). `no_new_privs` and yama `ptrace_scope` are real probes. `language_policy` stays informational. | **Done** |
| A `selfcheck=fail` stamp blocks the next strict/device selfcheck until `run/plna-init.boot` is removed or rewritten by a non-strict boot that passes. | **Done** (intentional fail closed) |
| Software TPM seal stub is **not** an attestation quote. Hardware TPM quote / measured boot is still unwired. Selfcheck reports the probe and does not claim a quote. | **Remaining** |
| MAC TE compile | **Remaining** |
| OEM key ceremony | **Remaining** |
| App net namespace (`CLONE_NEWNET` when `enable_net_ns`) | **Done** — default on; `--no-net-ns` debug only |
| `PLNA_STRICT` seccomp kills `socket`/`socketpair` for `AF_INET`/`INET6`/`NETLINK`/`PACKET`; AF_UNIX for ipcd allowed. Expanded privilege denylist. Full syscall allowlist still **Remaining** for device images. | **Done** (denylist+args) / allowlist remaining |
| Verified boot + dm-verity gate on real device images | **Remaining** |
| Immutable root + RW cells (`noexec` data, RO system/plna policy) — see [ADR-009](ADR-009-immutable-root-and-cells.md) | **Done** on scaffold (bind/remount + attest manifest); device dm-verity still Remaining |
| Blockchain / “random matrix” device consensus as OS defense | **Rejected** (theatre) |
