# Hub recovery shares — custody (3-of-5)

| Field | Value |
|-------|-------|
| **Status** | Normative with [ADR-011](ADR-011-hub-enroll-blank-device.md) |
| **Security** | **devopstem** — fail closed |
| **Date** | 2026-12-17 (v0.22.0: also gates Hub key rotate) |

## What this is

- **Not** Google Authenticator / TOTP.
- **Not** the owner password.
- **Not** enroll QR for terminals.

At Hub claim (and after every successful PIN recovery) PLNA mints a random **master** secret, stores only its **HMAC-SHA-512** verifier on disk, and shows **five Shamir shares**. Reconstructing the master requires **any 3 of 5**. One stolen share does not unlock the Hub.

The same **3-of-5** gate also unlocks **lost-Hub Step 2** key rotation (`enroll.rotate_hub_keys` / `hub-dashboard --rotate-hub-keys`): shares prove custody before `site-hub.seed` is rewritten, and the combined master derives `recovery.pub` / `recovery_sig` so LAN `hub_rotate` cannot be forged from `site-hub.seed` alone. Rotate verifies shares only — it does **not** burn the set (PIN recovery still burns + remints).

## What to save

For each share `1`…`5`:

1. **Write the text** under the QR (`N: XXXX-XXXX-…`) — authoritative backup.
2. Optionally photograph / scan the QR (`PLNA-RSHARE:1:N/5:…`) as a second copy of the **same** share.
3. Label: site name + share number + date. Keep shares in **different** places (e.g. owner safe, second admin, sealed envelope at HQ). Do **not** store all five on one phone.

You need **three different share numbers** to reset the owner password (F2×5 on lock / login → enter three shares → new password → confirm). The Hub validates format, distinct indices, Shamir combine, then HMAC — junk or duplicates are rejected and the verifier stays.

## After reset

Successful recovery **burns** the old shares. The UI shows a **new** set of five; save them the same way before continuing. Old printouts are dead.

## Threat model (honest)

| Threat | Mitigation |
|--------|------------|
| Finder of **one** paper/QR | Useless alone |
| Finder of **three** shares | Can reset owner PIN **and** rotate Hub keys (same as finding a Bitcoin seed with enough SLIP-39 shares) — physical custody is the control |
| Attacker with full disk image | Has HMAC only; cannot mint valid shares without the master |
| Thief with `site-hub.seed` but **no** 3 shares | Can still bump site epoch until rotate; cannot retire the Hub key ([ADR-014](ADR-014-revoke-epoch-trust.md)) |
| Brute-force / “quantum” narrative | 160-bit master; real risk is custody, not online guessing |

## Demo / product paths

- Product: `MintRecoveryShares` / `RecoverOwnerPinFromShares` in `plna_harden`; OOBE + Hub lock UI; Hub key rotate via `CombineRecoveryShares` + `enroll.rotate_hub_keys` (headless: `hub-dashboard --rotate-hub-keys`, 3 shares on stdin).
- Tests: `test_shamir`, `test_hub_recovery_e2e`, `test_recovery_qr`, `test_enroll_mint` (rotate path).
