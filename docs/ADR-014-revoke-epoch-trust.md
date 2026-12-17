# ADR-014: Device revoke, package security epoch, honest TPM trust

**Status:** Accepted (0.20.x)  
**Security by devopstem**

## Context

SECURITY.md honesty gaps blocked leaving scaffold: Hub Devices **was** a mint list (no kill switch), signed-old `.plna` could re-land CVEs, and TPM probe could imply hardware while sealing with an on-disk stub key. Device CRL + Fleet UI shipped in 0.20/0.21; **lost-Hub** kill-switch remains open ([CHECKLIST-ENDURING.md](CHECKLIST-ENDURING.md)).

## Decision

1. **Revocation** — signed Hub CRL keyed by TOFU `device_pub` (`data/hub/device_revoke.json`), minted via `securityd` `enroll.revoke`. Brokers/consume deny revoked pubs. Terminals with hub contact run `WipeIfDeviceRevoked` → blank cell. Offline stolen devices remain a residual risk until next online check.
2. **Anti-rollback** — optional `min_security_epoch` on signed package manifests; `data/system/security_epoch.json` per-package watermark; `packaged install` fail-closed on downgrade.
3. **Trust level** — `ProbeTpm` exposes `trust_level` ∈ `HW-ROOT | DEGRADED | NO-HW-ROOT`. Hardware seal only via optional tpm2-tss NV path; never label stub as hardware.

## Consequences

- mTLS short-lived device certs remain a later Store ceremony; CRL is the terminal kill switch (Hub-loss path still open).
- Measured-boot / PCR policy is out of scope until BSP.
- Operators must read `trust_level` on Hub/`securityd status` — stub demos are explicitly `NO-HW-ROOT`.
