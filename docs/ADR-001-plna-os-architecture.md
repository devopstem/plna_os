# ADR-001: PLNA OS — System Architecture

| Field | Value |
|-------|-------|
| **Status** | Accepted (Foundation) |
| **Date** | 2026-11-28 |
| **Author** | Chief Systems Architect / Security by devopstem |
| **Audience** | Senior platform, security, UI, and package engineers |
| **Scope** | Kernel interface boundary, userspace layout, `.plna` packages, UI stack, Zero Trust IPC/MAC |

---

## Context

PLNA OS управляет экосистемой умного дома, ритейла и IoT. Ядро — **модифицированный Hardened Linux** (не fork-from-scratch). Полный контроль — над userspace: init, демоны, runtime, пакеты, UI, security policy.

Цели:

1. **Security by default** — Zero Trust, signed code path, MAC, sandbox per app.
2. **Deterministic updates** — A/B slots + verified boot chain.
3. **Dual runtime** — native C++ system/apps + Kotlin/ART for application layer.
4. **Distinct UX** — Glassmorphism + neon (plna voice aesthetic), «hacker OS» clarity without clutter.
5. **Own package format** — `.plna` as cryptographically signed containers.

---

## Decision Summary

| Area | Decision |
|------|----------|
| Kernel | Linux Hardened (KSPP + Landlock + seccomp-bpf + namespaces + LSM hook) |
| Init | `plna-init` (PID 1), systemd **not** used as PID 1; optional systemd-compat shim later |
| IPC | `plna-ipc` — capability-token bus over Unix abstract sockets + sealed memfd |
| Packages | `.plna` = signed SquashFS + JSON manifest + Ed25519 detached signature |
| FS trust | dm-verity on `/system`, `/plna`; overlay + encrypted `/data` |
| UI | Custom Wayland compositor `plna-shell` + Skia/Vulkan scene graph (no Chromium shell) |
| Voice/Notify | `voiced` / `notifd` as privileged brokers; apps never own mic/speaker raw |
| Data | Room/SQLite only via `datad` broker; no direct DB file open from apps |
| MAC | SELinux-style Type Enforcement via `plna_mac` LSM policy + Landlock per-sandbox |

---

## 1. Architecture Layers

```
┌─────────────────────────────────────────────────────────────────────────┐
│ L5  Applications (.plna)                                                │
│     C++ native binaries  |  Kotlin/ART apps  |  PLNA System UI plugins  │
├─────────────────────────────────────────────────────────────────────────┤
│ L4  Application Framework                                               │
│     libplna-sdk (C++/JNI)  ·  Capability client  ·  UI toolkit (Glass)  │
├─────────────────────────────────────────────────────────────────────────┤
│ L3  System Services (privileged daemons, MAC subjects)                  │
│     packaged · ipcd · securityd · datad · voiced · notifd · netd · iotd │
├─────────────────────────────────────────────────────────────────────────┤
│ L2  Runtimes                                                            │
│     plna-exec (ELF loader + seccomp)  ·  ART (AOT/profile)  ·  libc++   │
├─────────────────────────────────────────────────────────────────────────┤
│ L1  Hardened Kernel                                                     │
│     namespaces · cgroups v2 · Landlock · seccomp · dm-verity · LSM MAC  │
└─────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Layer contracts

**L1 → L2:** только стабильный ABI ядра + PLNA-specific ioctls/`prctl` через `libplna-kernel`. Apps **не** вызывают raw syscalls кроме whitelist через SDK.

**L2 → L3:** runtime получает capability tokens от `securityd` при spawn; все IPC идут через `ipcd`.

**L3 → L4/L5:** демоны экспортируют typed interfaces (protobuf/flatbuffers over plna-ipc). Нет shared memory без sealed FD + MAC check.

### 1.2 Process spawn path (C++)

```cpp
// system/securityd/src/spawn_app.cpp
#include "plna/security/capability.hpp"
#include "plna/sandbox/landlock.hpp"
#include "plna/sandbox/seccomp.hpp"
#include "plna/mac/label.hpp"

namespace plna::security {

SpawnResult SpawnApp(const AppIdentity& id, const Manifest& m) {
  // 1. Verify package signature already done by packaged; re-check hash of mounted root.
  auto root = packaged::MountedRoot(id);
  VerifyMerkleRoot(root, m.content_hash);

  // 2. Mint short-lived capability set from manifest.permissions ∩ device policy.
  CapSet caps = securityd::MintCapabilities(id, m.permissions);

  // 3. Create user namespace + mount/pid/net/ipc namespaces (net may be shared via veth).
  SandboxConfig cfg{
      .uid_map = {id.app_uid},
      .root_ro = root.path,
      .data_rw = PathFor("/data/apps/") + id.package,
      .mac_label = mac::LabelFromManifest(m),
  };

  pid_t pid = sandbox::CloneInto(cfg);
  if (pid == 0) {
    landlock::Apply(m.filesystem_rules);
    seccomp::Apply(m.seccomp_profile);  // default: PLNA_STRICT
    mac::SetProcessLabel(cfg.mac_label);
    execve(m.entry.c_str(), /*argv*/, /*env with PLNA_CAP_TOKEN*/);
    _exit(127);
  }

  ipcd::RegisterEndpoint(pid, id, caps);
  return SpawnResult{.pid = pid, .token = caps.primary()};
}

}  // namespace plna::security
```

### 1.3 Dual runtime model

| Runtime | Use | Isolation |
|---------|-----|-----------|
| **C++ / ELF** | System UI, IoT drivers (userspace), performance-critical | `plna-exec` + Landlock + seccomp |
| **Kotlin / ART** | Business apps, retail UI flows | ART in private zygote-like `plna-zygote`; JNI only through `libplna-sdk` |

ART не получает прямой доступ к `/dev`, raw sockets или DB files. JNI bridge проверяет capability на каждый cross-boundary call.

```
  [Kotlin App] --JNI--> [libplna-sdk.so] --plna-ipc--> [system daemon]
                              │
                              └── CapToken in sealed memfd (CLOEXEC)
```

---

## 2. Filesystem Hierarchy

### 2.1 Layout

```
/
├── boot/                    # EFI/bootloader; not writable at runtime
├── system/                  # RO, dm-verity slot (A or B)
│   ├── bin/                 # plna-init, packaged, securityd, ...
│   ├── lib/                 # libc++, libplna-*, ART libs
│   ├── framework/           # UI framework, SDK stubs
│   └── etc/                 # system policy (also verity-covered)
├── plna/                    # RO platform layer (PLNA-owned, verity)
│   ├── voice/               # plna voice assets + models (encrypted at rest)
│   ├── themes/              # Glass/neon theme packs
│   ├── iot/                 # device profiles, Matter/Zigbee stacks (userspace)
│   └── keys/                # public keys only (root of trust pubkeys)
├── apps/                    # RO mounts of installed .plna (loop/squash per app)
│   └── <package>/           # bind-mounted from /data/app-images/<pkg>.sqfs
├── data/                    # RW, fscrypt / LUKS volume
│   ├── apps/<package>/      # private app sandbox storage
│   ├── system/              # daemon state
│   ├── db/                  # ONLY datad may open these files
│   └── cache/
├── security/                # policy store (MAC, keys metadata) — RW but MAC-locked
│   ├── mac/
│   ├── caps/
│   └── attest/
├── run/                     # tmpfs: sockets, tokens, ephemeral
│   └── plna-ipc/
├── vendor/                  # optional OEM RO partition (verity)
└── tmp/                     # tmpfs, noexec for untrusted
```

### 2.2 Read-only / verified boot chain

```
  ROM/OTP root key
       │
       ▼
  Bootloader (signed) ── verifies ──► Kernel+DTB+initramfs (signed)
       │
       ▼
  plna-init mounts:
       • /system  (dm-verity, slot A|B)
       • /plna    (dm-verity)
       • /vendor  (dm-verity, optional)
       • /data    (unlocked via TEE/OP-TEE or TPM-sealed key)
       │
       ▼
  Userspace refuses remount-rw of verity mounts (kernel lockdown + policy)
```

**Update model:** dual-slot A/B. `packaged` / `updated` writes inactive slot, verifies verity tree, switches bootloader slot, reboots. Rollback on failed boot attestation.

**Runtime hardening:**

- `/system`, `/plna`, `/apps/*` — `ro,nosuid,nodev` (+ `noexec` where applicable; app images may allow exec inside their mount with `MS_NOSUID`).
- App writes only under `/data/apps/<pkg>` via Landlock.
- `security/` writable only by `securityd` (MAC type `security_t`).

### 2.3 Mount example (init)

```cpp
// system/init/src/mount_roots.cpp
void MountVerified(const char* device, const char* mountpoint,
                   const uint8_t root_hash[32]) {
  SetupDmVerity(device, root_hash);
  if (mount(device, mountpoint, "ext4",
            MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOATIME, nullptr) != 0) {
    Fatal("verity mount failed: %s", mountpoint);
  }
}
```

---

## 3. `.plna` Package Specification

### 3.1 On-disk format

```
app.example.plna          # container (outer)
├── manifest.json         # UTF-8 JSON, canonicalized for signing
├── manifest.json.sig     # Ed25519 signature over SHA-512(manifest.json)
├── content.sqfs          # SquashFS image (zstd)
├── content.sqfs.sig      # Ed25519 over SHA-512(content.sqfs)
└── sbom.spdx.json        # optional SBOM (also signed if present)
```

Outer wrapper: ZIP-like or tar+zstd **without** compression of `.sqfs` (already compressed). Magic: `PLNA\x01`.

### 3.2 Manifest (JSON)

```json
{
  "plna_format": 1,
  "package": "com.plna.retail.pos",
  "version": "2.4.1",
  "version_code": 20401,
  "sdk_min": 3,
  "sdk_target": 5,
  "runtime": "art",
  "entry": "/app/bin/Main.dex",
  "entry_native": null,
  "content_hash": "sha512:8f3a...c21",
  "publisher": "plna-store",
  "permissions": [
    "plna.permission.IOT_CONTROL",
    "plna.permission.NOTIFY",
    "plna.permission.VOICE_LISTEN"
  ],
  "filesystem_rules": [
    { "path": "/data/apps/com.plna.retail.pos", "access": "rw" },
    { "path": "/plna/themes", "access": "ro" },
    { "path": "/system", "access": "none" }
  ],
  "seccomp_profile": "PLNA_STRICT",
  "mac_type": "app_retail_t",
  "ipc_exports": [],
  "ipc_imports": [
    "plna.service.iotd/v1",
    "plna.service.notifd/v1",
    "plna.service.voiced/v1"
  ],
  "ui": {
    "theme": "glass_neon",
    "surfaces": ["main", "overlay"],
    "wayland_role": "application"
  },
  "resources": {
    "memory_max_mb": 512,
    "cpu_weight": 100,
    "gpu": "shared"
  }
}
```

Canonicalization for signing: JCS (RFC 8785) — deterministic key order, no insignificant whitespace.

### 3.3 Ed25519 install verification

```cpp
// system/packaged/src/verify_plna.cpp
#include <sodium.h>

bool VerifyPlnaPackage(const std::filesystem::path& pkg_dir,
                       const std::vector<uint8_t>& publisher_pubkey) {
  auto manifest = ReadFile(pkg_dir / "manifest.json");
  auto msig = ReadFile(pkg_dir / "manifest.json.sig");
  if (crypto_sign_ed25519_verify_detached(
          msig.data(),
          reinterpret_cast<const unsigned char*>(manifest.data()),
          manifest.size(),
          publisher_pubkey.data()) != 0) {
    return false;
  }

  Manifest m = ParseManifest(manifest);
  auto sqfs = ReadFile(pkg_dir / "content.sqfs");
  auto csig = ReadFile(pkg_dir / "content.sqfs.sig");
  if (crypto_sign_ed25519_verify_detached(
          csig.data(),
          reinterpret_cast<const unsigned char*>(sqfs.data()),
          sqfs.size(),
          publisher_pubkey.data()) != 0) {
    return false;
  }

  // Bind content to manifest: hash must match.
  return Sha512Hex(sqfs) == StripPrefix(m.content_hash, "sha512:");
}
```

**Trust store:** `/plna/keys/publishers/*.pub` (verity-protected). Device-owner can enroll OEM keys via attested `securityd` ceremony. Debug builds use separate `debug_t` keys, disabled on production lockdown.

**Install flow:**

```
packaged install foo.plna
  → unpack to staging
  → verify Ed25519 (manifest + content)
  → check sdk_min / conflict / permissions vs policy
  → copy content.sqfs → /data/app-images/<pkg>.sqfs
  → register in packaged DB (via datad)
  → create /data/apps/<pkg> (fscrypt key per app)
  → optional: pre-create MAC contexts
```

### 3.4 Sandbox isolation

Per app at spawn:

| Mechanism | Role |
|-----------|------|
| User namespace | Map to unique `app_uid` |
| Mount namespace | Private view; only allowed binds |
| PID namespace | Hide other apps |
| Network namespace | Default deny; `netd` grants veth/proxy |
| Landlock | Path-level allowlist from manifest |
| seccomp-bpf | `PLNA_STRICT` syscall filter |
| cgroups v2 | memory/cpu/io from `resources` |
| MAC (`plna_mac`) | TE: `app_*_t` cannot read `data_db_t` |
| Capability tokens | IPC authorization (Zero Trust) |

Apps never receive `CAP_SYS_ADMIN`, raw `/dev/kmsg`, or access to other apps' `/data/apps/*`.

---

## 4. UI/UX Framework

### 4.1 Graphics stack decision

| Option | Verdict |
|--------|---------|
| Full web (Electron/Chromium) | **Reject** — huge TCB, XSS, hard MAC |
| LVGL alone | **Reject as primary** — good for MCU panels, weak for Glass/neon desktop-class |
| Qt/QML | Acceptable fallback; heavier licensing/stack |
| **Wayland + custom compositor + Skia/Vulkan** | **Accept** |

**Stack:**

```
  Apps (C++ toolkit or Kotlin → JNI UI)
       │  Wayland client protocol (xdg-shell + plna-shell extensions)
       ▼
  plna-shell (compositor)
       │  Vulkan primary, Skia for 2D/glass blur
       ▼
  DRM/KMS + GBM  (or Weston-less direct)
```

**Why Wayland:** explicit surfaces, isolation-friendly (no global clipboard/sniffing by default), extensions for glass blur regions and neon accent layers.

**Glassmorphism implementation notes:**

- Backdrop blur via compositor-side effect on designated surface regions (`plna_glass_v1` protocol).
- Neon accents as theme tokens from `/plna/themes/glass_neon.json` — apps consume tokens, don’t hardcode.
- «Hacker OS» = dense information hierarchy, monospace for system consoles, high-contrast focus rings — not green-on-black cliché.

### 4.2 Notifications

`notifd` is the only process that can present system surfaces for alerts.

```
  App --(cap: NOTIFY)--> ipcd --> notifd --> plna-shell (layer-shell overlay)
```

Apps post structured Notification protobuf; no drawing own full-screen hijack without `SYSTEM_ALERT` (signature-restricted).

### 4.3 Voice (plna voice)

```
  Mic ──► voiced (exclusive HW) ──ASR/NLU──► intent bus
                              │
                              ├──► shell commands (system intents)
                              └──► app intents (if app registered + VOICE_LISTEN)
```

- Hotword / always-on only inside `voiced`.
- Apps receive **intents + transcripts**, never raw PCM (unless rare `VOICE_RAW` OEM permission).
- UI shows voice orb / neon waveform via shell plugin, not per-app.

### 4.4 Toolkit sketch

C++ apps use `libplna-ui` (scene graph). Kotlin apps use Compose-like layer compiling to the same Wayland client or a shared UI process — prefer **one rendering path** to avoid dual visual bugs.

---

## 5. Security Architecture

### 5.1 Zero Trust IPC

Every call:

1. Authenticate process identity (PID + MAC label + package id from `packaged`).
2. Authorize via capability token (minted by `securityd`, TTL-bound, audience-bound).
3. Encrypt/integrity: Unix socket + HMAC or sealed memfd; no trust in peer path strings.

```cpp
// libplna-ipc/src/client_call.cpp
Expected<Bytes> IpcClient::Call(ServiceId svc, MethodId method, BytesView req) {
  auto tok = capability::Current();
  if (!tok.Allows(svc, method)) {
    return Error::Denied;
  }
  IpcHeader hdr{
      .token_id = tok.id(),
      .svc = svc,
      .method = method,
      .nonce = RandomNonce(),
  };
  return transport_.Request(hdr, req);  // ipcd validates token + MAC
}
```

**No ambient authority:** holding a file descriptor to a socket is insufficient without a valid token.

### 5.2 Mandatory Access Control

Policy language: subset of Type Enforcement (compatible with compiling to SELinux or custom `plna_mac` LSM).

Example types:

| Type | Subject / Object |
|------|------------------|
| `system_daemon_t` | packaged, securityd, ipcd |
| `datad_t` | database broker |
| `app_untrusted_t` | default apps |
| `app_retail_t` | retail packages |
| `data_db_t` | `/data/db/*` |
| `app_private_t` | `/data/apps/<pkg>` |

Rules (conceptual):

```
allow datad_t data_db_t : file { read write map };
neverallow app_*_t data_db_t : file { read write open };
allow app_retail_t iotd_t : plna_ipc { call } if cap IOT_CONTROL;
```

Landlock is **defense in depth**, not a substitute for MAC.

### 5.3 Protecting Room/SQLite

**Rule:** application processes must never open SQLite/Room files directly.

```
  [App] --IPC Query/Mutation--> [datad] --opens--> /data/db/*.sqlite
                                   │
                                   ├── SQL allowlist / prepared templates
                                   ├── per-app logical schema (row-level + key prefix)
                                   └── audit log to securityd
```

- Files owned by `datad` UID, mode `0600`, MAC `data_db_t`.
- Room on Kotlin side is a **client stub** generating IPC ops, not `SQLiteOpenHelper` on a local path.
- Optional: SQLCipher under `datad` with key in TEE; apps never see key.

```cpp
// system/datad/src/query_gate.cpp
Status Datad::Exec(const CapToken& tok, const Query& q) {
  mac::AssertCallerNot(tok.pid(), "data_db_t");  // caller must not be db type
  if (!policy::AllowsSchema(tok.package(), q.schema)) {
    return Status::Denied;
  }
  return db_.ExecutePrepared(q.template_id, q.params);
}
```

### 5.4 Threat model (short)

| Threat | Mitigation |
|--------|------------|
| Tampered system image | dm-verity + verified boot |
| Malicious .plna | Ed25519 + publisher trust store |
| Cross-app data theft | namespaces + Landlock + MAC + private dirs |
| DB exfiltration | datad-only access |
| IPC spoofing | capability tokens + MAC |
| Compromised app → root | seccomp + no CAP_SYS_ADMIN + lockdown |
| Mic eavesdropping | voiced exclusive + intent-only |

---

## 6. Core Daemons (reference)

| Daemon | Responsibility |
|--------|----------------|
| `plna-init` | PID 1, mounts, cgroups, spawn supervisors |
| `securityd` | Caps, keys, attest, spawn policy |
| `ipcd` | Zero Trust message router |
| `packaged` | Install/update/verify `.plna` |
| `datad` | SQLite/Room broker |
| `voiced` | plna voice pipeline |
| `notifd` | Notifications |
| `netd` | Wi-Fi / cellular failover / DNS / HTTP policy |
| `bled` | BLE sensors + iBeacon ranging (Planogram indoors) |
| `locd` | GNSS / fused location |
| `mqttd` / `iotd` | MQTT + smart venue / ESP32 fabric |
| `camerad` | Mediated camera / barcode scan |
| `audiod` | PipeWire audio broker |
| `voiced` | Daemon wake-word + ASR intents |
| `gpiod` | GPIO relays (Game Club / Pi) |
| `usbd` | Fiscal / scales / printers |
| `powerd` | Battery + power hints |
| `inputd` | Multitouch calibration |
| `updated` | A/B OTA |
| `plna-shell` | Wayland compositor + kiosk + Daemon orb |

---

## 7. Consequences

### Positive

- Clear TCB: kernel + few daemons; apps outside trust boundary.
- Dual runtime without exploding attack surface (single IPC/cap model).
- Updatable, auditable packages with real crypto (Ed25519).
- UI stack sized for embedded + neon glass aesthetic without browser TCB.

### Negative / costs

- Custom compositor and IPC = engineering investment.
- ART porting/maintenance on hardened userspace.
- Developers must use SDK/broker patterns (no raw SQLite paths).
- Policy (MAC + caps) becomes a product — needs tooling and CI policy tests.

### Follow-ups (ADR-002+)

- ADR-002: plna-ipc wire format (FlatBuffers + token schema)
- ADR-003: Verified boot & A/B update state machine — **Accepted**: [ADR-003](ADR-003-verified-boot-ab-images.md)
- ADR-004: `plna_glass_v1` Wayland protocol + UI languages — **Accepted**: [ADR-004](ADR-004-ui-stack-glass-wayland.md)
- ADR-005: ART integration & zygote security
- ADR-006: IoT fabric (Matter) isolation model
- ADR-007: Ecosystem capabilities (retail / smart home / Game Club) — **Accepted**: [ADR-007](ADR-007-ecosystem-capabilities.md)
- ADR-008: Hard core security requirements — **Accepted**: [ADR-008](ADR-008-hard-core-security.md)
- ADR-009: Application SDK (`libplna-sdk`) — scaffold in `libs/plna_sdk/` (C++/C/JNI); freeze before default apps

---

## Appendix A — Permission catalog

Canonical list: [`schemas/capabilities.catalog.json`](../schemas/capabilities.catalog.json) ([ADR-007](ADR-007-ecosystem-capabilities.md)).

```
# Network / location
plna.permission.NETWORK
plna.permission.NETWORK_ADMIN          # Wi-Fi profiles — OEM/signature
plna.permission.BLUETOOTH_SCAN
plna.permission.BLUETOOTH_ADVERTISE
plna.permission.LOCATION

# Media / voice
plna.permission.CAMERA
plna.permission.CAMERA_SCAN
plna.permission.AUDIO_PLAY
plna.permission.AUDIO_RECORD
plna.permission.VOICE_LISTEN
plna.permission.VOICE_RAW              # OEM / signature restricted

# IoT / peripherals
plna.permission.IOT_CONTROL
plna.permission.IOT_MQTT
plna.permission.GPIO_CONTROL
plna.permission.USB_PERIPHERAL

# Data / UI / power
plna.permission.DATA_READ
plna.permission.DATA_WRITE
plna.permission.DATA_EXPORT            # mediated by datad
plna.permission.NOTIFY
plna.permission.SYSTEM_ALERT           # signature restricted
plna.permission.POWER_READ
plna.permission.POWER_HINT
plna.permission.KIOSK_EXIT             # admin only
```

## Appendix B — Seccomp profile sketch

`PLNA_STRICT`: allow `read/write/close/exit/futex/mmap/mprotect(PROT_EXEC limited)/poll/recvmsg/sendmsg/memfd_create/...`; deny `ptrace`, `mount`, `reboot`, `init_module`, raw `socket(AF_PACKET)`, `open` of `/proc/kcore`, etc. Exact list maintained as BPF source under `/system/etc/seccomp/`.
