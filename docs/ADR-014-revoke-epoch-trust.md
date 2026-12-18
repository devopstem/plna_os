# ADR-014: Device revoke, package security epoch, honest TPM trust

**Status:** Accepted (0.22.x; Step 2 harden in 0.23)  
**Security by devopstem**

## Context

SECURITY.md honesty gaps blocked leaving scaffold: Hub Devices **was** a mint list (no kill switch), signed-old `.plna` could re-land CVEs, and TPM probe could imply hardware while sealing with an on-disk stub key. Device CRL + Fleet UI shipped in 0.20/0.21; **lost-Hub** Steps 1/1b/2 (site enroll epoch, LAN watermark, recovery-gated hub key rotate) shipped in **0.22** ([CHECKLIST-ENDURING.md](CHECKLIST-ENDURING.md)).

## Decision

1. **Revocation** — signed Hub CRL keyed by TOFU `device_pub` (`data/hub/device_revoke.json`), minted via `securityd` `enroll.revoke`. Brokers/consume deny revoked pubs. Terminals with hub contact run `WipeIfDeviceRevoked` → blank cell. Offline stolen devices remain a residual risk until next online check.
2. **Anti-rollback** — optional `min_security_epoch` on signed package manifests; `data/system/security_epoch.json` per-package watermark; `packaged install` fail-closed on downgrade.
3. **Trust level** — `ProbeTpm` exposes `trust_level` ∈ `HW-ROOT | DEGRADED | NO-HW-ROOT`. Hardware seal only via optional tpm2-tss NV path; never label stub as hardware.
4. **Site enroll epoch (lost-Hub Step 1)** — signed `data/hub/site_enroll_epoch.json` (`plna_site_epoch_format=1`, monotonic `epoch`, Ed25519 under `site-hub` like CRL) plus raise-only `site_enroll_epoch.floor` so deleting the signed file cannot reset to 1. `enroll.mint` embeds `site_enroll_epoch`; `enroll.bump_site_epoch` / `enroll.site_epoch` via `securityd` (`ENROLL_MINT`). Terminal raise-only watermark `data/system/site_enroll_epoch.json` on apply; `VerifyPersistedEnroll` → `CheckSiteEnrollEpoch` DENIES stale mints. **Honest limit:** this invalidates *old* enrolls after a *trusted* operator bump; a thief who still holds `site-hub.seed` can bump too. Full lost-Hub kill needs Step 2 (recovery-gated hub key rotation + new `enroll.hub.pub`).
5. **LAN watermark raise (Step 1b)** — Hub serves `GET /v1/site_epoch` (sysroot `data/hub/site_enroll_epoch.json`). Terminal `netd` `http_get_hub` allowlists that path and preflights it before other Hub GETs; `ApplyLanSiteEnrollEpoch` verifies under `enroll.hub.pub` then raise-only updates the terminal watermark (no mint re-apply). Offline miss is residual; poisoned sig is **DENIED**.
6. **Hub key rotation (lost-Hub Step 2)** — `securityd` `enroll.rotate_hub_keys` gated by Shamir **3-of-5** `CombineRecoveryShares` (verify only; custody not burned). Rewrites `site-hub.seed`/`site-hub.pub`, resigns Hub enroll + CRL, bumps site epoch under the **new** seed, then persists `data/hub/hub_key_rotate.json` **last** (`plna_hub_rotate_format=2`) signed by the **old** hub key **and** `recovery_sig` under `recovery.pub` (Ed25519 derived from recovery master via HMAC-SHA-512). Mint embeds `hub_recovery_pub`; apply persists `enroll.recovery.pub`. Hub serves `GET /v1/hub_rotate`; `netd` preflights it; `ApplyLanHubKeyRotate` verifies hub+recovery sigs under current `enroll.hub.pub` + `enroll.recovery.pub`, raise-only watermark, then replaces terminal `enroll.hub.pub`. Seed-only forge of the announce is **DENIED**. Persisted enroll signed by the old key fails re-verify until remint (intentional fleet kill).
7. **HW-ROOT site-hub seed** — when `ProbeTpm().hardware_seal`, `LoadHubSeed` unseals only (no plaintext `site-hub.seed` fallback); claim/rotate shred plaintext after successful HW seal. Stub/DEGRADED may keep on-disk seed (trust_level honest).

## Consequences

- mTLS short-lived device certs remain a later Store ceremony; CRL is the terminal kill switch; site epoch is mass mint invalidation (not key retirement).
- Measured-boot / PCR policy is out of scope until BSP.
- Operators must read `trust_level` on Hub/`securityd status` — stub demos are explicitly `NO-HW-ROOT`.
- Terminals enrolled before `hub_recovery_pub` must remint before LAN rotate (format 2) can succeed.
