# ADR-013: PLNA Store (Hub / Terminal) — unified `.plna`

| Field | Value |
|-------|-------|
| **Status** | Accepted (Architecture) |
| **Date** | 2026-12-04 |
| **Author** | Security by **devopstem** |
| **Depends on** | [ADR-001](ADR-001-plna-os-architecture.md), [ADR-008](ADR-008-hard-core-security.md), [ADR-011](ADR-011-hub-enroll-blank-device.md), [ADR-012](ADR-012-platform-command-surface.md) |

---

## Context

ADR-011 makes the site **hub** the only distribution point for `.plna` packages. Terminals (phones / panels / SCO) must not pull software from the public Internet. Product needs a **PLNA Store** that:

- uses **one** package format on x86_64 and aarch64;
- runs in **Hub** vs **Terminal** roles;
- stays Zero Trust (no app-owned raw sockets; fail-closed crypto).

---

## Decision summary

1. **Do not split the `.plna` format.** Same layout (`manifest.json` + sigs + `content.sqfs`), same Ed25519 + SHA-512 content hash. Different **build artifacts** per ABI (`abi`: `x86_64` | `aarch64` | `any`).
2. **Split Store modes**, not formats:
   - **Hub** — may sync a catalog via mediated `netd` Internet; stores packages under `data/hub-store/`; serves terminals on LAN.
   - **Terminal** — fetches **only** from the enrolled hub endpoint; binary built **without** a global HTTP client.
3. **Install TCB stays in C++ `packaged`.** Rust Store verifies orchestration + staging; it does not reimplement unsquash / Landlock install.
4. **`plna-stored` is a system broker.** UI logic lives in `plna-store-ui` (and later a dashboard `.plna`) talking only via `ipcd` → `run/plna-app-ipc`.
5. **No telemetry / no third-party phones-home.** Local site only.

---

## Package format (unchanged contract)

On-disk package directory (ADR-001):

```
manifest.json
manifest.json.sig
content.sqfs
content.sqfs.sig
```

- Detached Ed25519 over each signed file; publisher key in `/plna/keys/publishers/{publisher}.pub`.
- `content_hash` = `sha512:…` (manifest schema). Enroll transport may also list SHA-256 of `content.sqfs` for list integrity — **install still requires packaged Ed25519 + SHA-512**.
- Optional `abi` selects which artifact a device may install.

---

## Hub store layout

```
{sysroot}/data/hub-store/
  index.json
  index.json.sig
  tls/
    hub.crt                       # self-signed LAN cert (generated if missing)
    hub.key                       # mode 0600; never copied to terminals here
  pkgs/
    <package>-<version>.plna/     # directory package
  publishers/
    <publisher>.pub               # staging mirror of trust store
```

Enroll URL mapping (existing jail):

`plna://hub/pkgs/<name>` → `{hub-store}/pkgs/<name>/`  
(single path segment; no symlink escape — see `enroll_apps`).

Legacy `--hub-store` roots that already contain package dirs at the top level remain valid for enroll apply; new Store prefers the `pkgs/` subtree and may advertise both during migration.

### Hub → Terminal LAN API (broker-owned)

Served only by Hub-mode `plna-stored` (not by apps):

| Method | Purpose |
|--------|---------|
| `GET /v1/catalog` | Signed `index.json` (+ `.sig`) |
| `GET /v1/catalog.sig` | Detached Ed25519 over `index.json` |
| `GET /v1/site_epoch` | Signed Hub `site_enroll_epoch.json` (lost-Hub Step 1b watermark raise) |
| `GET /v1/hub_rotate` | Old-key LAN announce embedding `new_hub_pub` (lost-Hub Step 2) |
| `GET /v1/pkgs/{id}/{version}/bundle` | Package directory stream |

AuthZ MVP: `{hub-store}/site.token` (0600) required on every GET as `X-Plna-Hub-Token` / `Authorization: Bearer`. Terminals install the same bytes as `data/system/hub.site.token` at enroll apply. Default Hub bind is `127.0.0.1` (`--listen-addr` for LAN). Anonymity to “the whole Internet” is forbidden.

Hub LAN is TLS (rustls). First Hub start generates `{hub-store}/tls/hub.crt` and `hub.key` when both are missing (create uses `O_NOFOLLOW|O_EXCL`; symlink plant is DENIED). Terminals do not trust that cert anonymously. Enroll apply copies `hub.crt` → `{sysroot}/data/system/hub.tls.crt` (or requires signed `hub.tls_pin_sha256`). `netd` `http_get_hub` uses TLS unless signed `hub.tls` is false; a request body may force TLS on and cannot downgrade. No pin and no `hub.tls.crt` is DENIED. Brokers also require `SO_PEERCRED` peer `ipcd` / `plna-shell` (tests: `PLNA_ALLOW_BROKER_DIRECT=1` or `test_*`).

### Local IPC (`plna.service.stored/v1`)

Methods (permission-mapped in ipcd): `status`, `catalog_list`, `verify_local`, `ingest_local`, `publish`, `sync_remote` (Hub only), `fetch_hub` (Terminal only), `install`.

### Store package gates (fail closed)

Before Hub catalog mutation or Terminal `packaged install`, `plna-store-core` runs numbered gates. Bad packages return `DENIED: store gate N/7 (name): …` — no silent allow.

| # | Name | Check |
|---|------|--------|
| 1 | layout | Exactly four signed members; no symlinks/extras |
| 2 | manifest | Schema validate; package / version / publisher / entry shape |
| 3 | permissions | Deny-by-default allowlist (`plna.permission.*`) |
| 4 | abi | Host ABI match (or `any`) |
| 5 | publisher | Trust key present (32-byte regular file) |
| 6 | crypto | Ed25519 detached sigs + SHA-512 `content_hash` |
| 7 | integrity | Non-empty `content.sqfs` |

`verify_local` (STORE_READ) runs the same gates without writing the catalog. Ingest re-runs gates on the staged copy before `index.json` resign.

---

## Terminal mode

1. Load `data/system/enroll.json` + re-verify with `enroll.hub.pub` (ADR-011).
2. Read hub endpoint from enroll `hub` object: `id`, `host` and/or `ipv4`, `port`.
3. Fetch via **hub-only** transport (see netd below) into `data/system/store-staging/` — never straight into `apps/`.
4. `verify` Ed25519 + hashes; then `packaged install --root …`.
5. Discovery: enroll endpoint is **authoritative**. Optional mDNS (`_plna-store._tcp`) is a hint only; accept iff IP/host matches enroll allowlist **and** challenge against hub pubkey succeeds. No trust-on-first-use UDP.

---

## Networking (Zero Trust)

Apps and Store UI **must not** call `socket`/`connect`/`bind`. All egress:

`caller → ipcd → netd` (or Hub `stored` LAN bind as a broker).

`http_get_hub` paths are allowlisted (`/v1/catalog`, `/v1/catalog.sig`, `/v1/site_epoch`, `/v1/hub_rotate`, `/v1/pkgs/{id}/{ver}/bundle`). On Hub GETs, `netd` preflights `GET /v1/hub_rotate` then `GET /v1/site_epoch`: rotate verifies under current `enroll.hub.pub` and may replace it; epoch then raise-only updates the watermark (Steps 1b/2). Network miss is ignored; bad signature is **DENIED**. Hub plaintext (`hub.tls: false` or body `tls:false`) is **DENIED**. Connect uses enrolled **ipv4 only** (no DNS — anti-rebind).

Today `netd` blocks RFC1918 / link-local / loopback for generic `http_get`. Terminal→Hub therefore requires a **hub allowlist**:

- Enrolled hub `ipv4`/`host` loaded into netd policy, **or**
- Dedicated `http_get_hub` that only permits that destination.

Until that C++ path lands, Rust `plna-net` exposes a `Transport` trait; the `terminal_hub_only` feature compiles **without** Internet client code. Hub builds may enable `hub_internet` for mediated public sync only.

---

## Rust workspace (implementation home)

```
rust/crates/
  plna-crypto      # Ed25519, SHA-512
  plna-pkg         # manifest parse / layout
  plna-net         # Transport; feature-gated
  plna-store-core  # StoreConfig, verify/fetch/install
  plna-store-ui    # OS-agnostic UI intents (no network)
  plna-stored      # broker binary --mode hub|terminal
```

Rules: pinned Cargo versions; `forbid(unsafe_code)` on store crates; no telemetry crates.

---

## Security non-negotiables

- Fail closed: bad sig, bad hash, unknown publisher, ABI mismatch, missing hub allow → **deny**.
- Terminal binary must not contain a global Internet HTTP client.
- No sideload / unsigned install on device images.
- No supply-chain float: Cargo deps pinned; no `*` / `latest`.
- Branding / trust root attribution: **devopstem**.

---

## Non-goals (this ADR)

- Full production mDNS. Public-CA TLS (LAN uses a pinned self-signed hub cert).
- Replacing C++ `packaged` install TCB.
- Public cloud telemetry or third-party analytics.
- Splitting PC vs phone into different package formats.

---

## Consequences

**Positive:** one enroll + store story; Hub/Terminal roles match product; Zero Trust net boundary stays enforceable in code features.

**Shipped:** `netd` `http_get_hub` (enroll-bound, TLS with pin or `hub.tls.crt`); enroll mint `--hub-*`; ABI gate; hub `index.json` sign/verify; store-staging quarantine + Landlock helper; Hub LAN TLS serve (`/v1/catalog`, `/v1/catalog.sig`, `/v1/site_epoch`, `/v1/hub_rotate`, PLNA1 `/v1/pkgs/.../bundle`); Terminal fetch via Unix IPC → `http_get_hub` (no Internet client); Step 1b/2 hub-rotate + site-epoch preflight on Hub GETs.

**Follow-ups:** seat/floor maps (`.plna`); `sync_remote` / multi-Hub catalog; live V4L2 still→QR in OOBE; stored auto-config polish. Rooms catalog + dashboard Rooms pane shipped. See [CHECKLIST-ENDURING.md](CHECKLIST-ENDURING.md).

**Shipped (gap close):** `apps/hub_dashboard` mint/list/**Fleet revoke** via ipcd→`securityd` (no app sockets); OOBE Wayland seat + `ConnectWifiViaNetd` (`wifi_connect_trusted`); enroll apply copies `hub_store/tls/hub.crt` → `data/system/hub.tls.crt`; OOBE can consume `camerad` `decode_qr` from `data/system/oobe_qr.png`.

**Shipped (one verify gate):** C++ `plna_manifest::VerifySignedPackageDir` is the single signed-`.plna` layout/Ed25519/hash gate shared by `packaged` and shell OOBE — fail closed, no third independent verifier. Store gates (Rust `plna-store-core`) remain the Hub/Terminal catalog path; they do not replace this install TCB check.

**Shipped (Hub LAN field path):** Hub claim runs `EnsureHubTls` (self-signed `hub.crt`/`hub.key`, no rotate) and writes `data/system/hub.tls.pin`. `enroll.mint` embeds `hub.tls_pin_sha256` + port **8743** (plna-stored default). `netd ifaces` exposes IPv4 for mint endpoint selection. Bring-up: `scripts/run_hub_store.sh` (loopback default; `PLNA_HUB_LISTEN_ADDR` for site LAN).

**OOBE (shell):** blank devices run `plna-shell` OOBE (lang → trusted Wi‑Fi via `netd`/`nmcli` → enroll profile apply). No-NM hosts: DENIED unless `PLNA_DEMO=1` stub-demo. Wayland shows BLANK DEVICE until enrolled.
