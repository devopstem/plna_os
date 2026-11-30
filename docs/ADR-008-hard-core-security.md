# ADR-008: Hard Core Security Requirements

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-11-29 |
| **Author** | Security by devopstem |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md), [ADR-003](ADR-003-verified-boot-ab-images.md), [ADR-007](ADR-007-ecosystem-capabilities.md) |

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
10. Default apps **blocked** until core selfcheck passes (`securityd selfcheck`).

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

**Follow-ups:** wire `selfcheck` into `plna-init` boot gate on device images; MAC TE compile; OEM key ceremony.
