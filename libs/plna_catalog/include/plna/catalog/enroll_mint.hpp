#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll.hpp"

namespace plna::catalog {

// Hub-minted terminal enrolls: 16–32 random bytes as lowercase hex.
constexpr int kEnrollNonceHexMin = 32;
constexpr int kEnrollNonceHexMax = 64;
constexpr int kEnrollMintTtlDefaultSec = 300;
constexpr int kEnrollMintTtlMaxSec = 900;

bool EnrollNonceFormatOk(std::string_view nonce_hex);

// Non-site.hub profiles must carry a well-formed one-time nonce.
EnrollValidation RequireHubMintNonce(const nlohmann::json& profile);

struct EnrollMintRequest {
  std::string device_role;
  std::string site_id;
  std::string scope;
  std::string room_name;
  std::int64_t ttl_sec = kEnrollMintTtlDefaultSec;
  std::string hub_id;
  std::string hub_ipv4;
  int hub_port = 8743;  // plna-stored default (ADR-013)
  bool hub_tls = true;
  std::string hub_tls_pin_sha256;  // optional; else load from data/system/hub.tls.pin
};

struct EnrollMintResult {
  bool ok = false;
  std::string error;
  std::string path;        // relative under sysroot, e.g. data/hub/enrolls/…
  nlohmann::json profile;  // signed profile (no priv material)
};

// Read site-hub.seed in-process, mint short-TTL signed enroll + pending nonce.
// Never returns seed bytes. Writes 0600 under data/hub/enrolls/.
EnrollMintResult MintEnrollProfile(const std::filesystem::path& sysroot,
                                   const EnrollMintRequest& req,
                                   std::int64_t now_unix);

struct EnrollConsumeRequest {
  std::string nonce;
  std::string device_pub_hex;  // optional TOFU: 64 hex chars (32-byte Ed25519 pub)
  std::string scope;           // optional bind check / TOFU binding key
};

struct EnrollConsumeResult {
  bool ok = false;
  std::string error;
  bool already = false;  // idempotent success if same nonce+device already bound
};

// Fail closed on reuse. Idempotent when same device_pub re-registers.
EnrollConsumeResult ConsumeEnrollNonce(const std::filesystem::path& sysroot,
                                       const EnrollConsumeRequest& req,
                                       std::int64_t now_unix);

// Terminal offline path: claim nonce locally once. Residual multi-device risk
// until hub online consume (documented in SECURITY.md).
EnrollValidation LockEnrollNonceLocal(const std::filesystem::path& sysroot, std::string_view nonce);

// Load binding for scope (TOFU). present=false if none.
struct DeviceBinding {
  bool present = false;
  std::string scope;
  std::string device_pub_hex;
  std::string nonce;
  std::int64_t bound_at = 0;
};

EnrollValidation LoadDeviceBinding(const std::filesystem::path& sysroot,
                                   std::string_view scope,
                                   DeviceBinding* out);

// Fail closed when a binding exists and pub mismatches.
EnrollValidation EnforceDeviceBinding(const DeviceBinding& bind, std::string_view device_pub_hex);

struct EnrollRevokeRequest {
  std::string device_pub_hex;
  std::string scope;
  std::string reason;
};

struct EnrollRevokeResult {
  bool ok = false;
  std::string error;
  bool already = false;
};

// Append device_pub to signed Hub CRL (data/hub/device_revoke.json).
EnrollRevokeResult RevokeDevice(const std::filesystem::path& sysroot,
                                const EnrollRevokeRequest& req,
                                std::int64_t now_unix);

bool IsDeviceRevoked(const std::filesystem::path& sysroot, std::string_view device_pub_hex);

nlohmann::json LoadRevokeList(const std::filesystem::path& sysroot);

// Terminal: if local device.pub is on Hub CRL (hub_root), wipe enroll cell.
// Residual risk while offline — documented in SECURITY.md.
EnrollValidation WipeIfDeviceRevoked(const std::filesystem::path& terminal_root,
                                     const std::filesystem::path& hub_root,
                                     std::int64_t now_unix);

// --- Site enroll epoch (lost-Hub Step 1) ---
// Signed Hub file data/hub/site_enroll_epoch.json. Mint embeds site_enroll_epoch.
// Terminal watermark data/system/site_enroll_epoch.json — raise-only on apply.
// Does NOT rotate site-hub keys (that is Step 2 / recovery-gated). Honest: a
// thief who still holds site-hub.seed can bump too; this invalidates *old* mints
// after a trusted operator bump + re-enroll / later LAN watermark raise.

struct SiteEpochBumpResult {
  bool ok = false;
  std::string error;
  std::int64_t epoch = 0;
};

// Current Hub epoch. Missing file → 0. Corrupt/unsigned → -1 (fail closed).
std::int64_t LoadHubSiteEnrollEpoch(const std::filesystem::path& sysroot);

// Ensure Hub file exists (create signed epoch=1 if missing). Returns epoch or -1.
std::int64_t EnsureHubSiteEnrollEpoch(const std::filesystem::path& sysroot, std::int64_t now_unix);

// Monotonic bump (reject decrease). Mediated via securityd enroll.bump_site_epoch.
SiteEpochBumpResult BumpHubSiteEnrollEpoch(const std::filesystem::path& sysroot,
                                           std::int64_t now_unix);

// Terminal local watermark (unsigned). Missing → 0. Corrupt → -1.
std::int64_t LoadTerminalSiteEnrollEpoch(const std::filesystem::path& sysroot);

// Raise-only write of terminal watermark. Refuse decrease / corrupt store.
bool RaiseTerminalSiteEnrollEpoch(const std::filesystem::path& sysroot, std::int64_t epoch);

// Fail closed when watermark > profile site_enroll_epoch (or field missing).
EnrollValidation CheckSiteEnrollEpoch(const std::filesystem::path& sysroot,
                                      const nlohmann::json& profile);

// Verify signed site epoch doc under an explicit hub pub (terminal: enroll.hub.pub).
bool VerifySiteEpochDocument(const nlohmann::json& doc, std::span<const uint8_t> hub_pub32);

// LAN Step 1b: verify doc under enroll.hub.pub, then raise-only terminal watermark.
EnrollValidation ApplyLanSiteEnrollEpoch(const std::filesystem::path& sysroot,
                                         const nlohmann::json& doc);

// --- Hub key rotation (lost-Hub Step 2) ---
// Recovery-gated (Shamir 3-of-5 combine). Rewrites site-hub.seed/pub, bumps epoch,
// persists LAN transition doc (plna_hub_rotate_format=2) signed by the *old* hub key
// plus recovery_sig under recovery.pub. Announce is written only after new keys commit.
// Apps never see seed bytes. Does not burn recovery shares (custody stays).

struct HubKeyRotateResult {
  bool ok = false;
  std::string error;
  std::int64_t epoch = 0;
  std::string new_hub_pub_hex;
};

// Gate: CombineRecoveryShares (verify only). Fail closed — no partial key rewrite.
HubKeyRotateResult RotateHubSiteKeys(const std::filesystem::path& sysroot,
                                     const std::vector<std::string>& recovery_shares,
                                     std::int64_t now_unix);

// Verify hub_key_rotate.json under old enroll.hub.pub + enroll.recovery.pub (format 2).
bool VerifyHubRotateDocument(const nlohmann::json& doc,
                             std::span<const uint8_t> hub_pub32,
                             std::span<const uint8_t> recovery_pub32);

// LAN: verify hub+recovery sigs → raise watermark → replace enroll.hub.pub.
// Idempotent when current pub already equals new_hub_pub. Persisted enroll.json signed
// by the old key will fail re-verify until remint (intentional fleet kill).
EnrollValidation ApplyLanHubKeyRotate(const std::filesystem::path& sysroot,
                                      const nlohmann::json& doc);

// --- Hub rooms catalog (operator inventory; not terminal trust) ---
// Unsigned Hub-local JSON data/hub/rooms.json. Mint still goes through enroll.mint.
// Delete removes catalog row only — does not revoke fleet bindings.

struct HubRoom {
  std::string scope;
  std::string room_name;
  std::string device_role;
  std::int64_t updated_at = 0;
};

struct HubRoomsResult {
  bool ok = false;
  std::string error;
  std::vector<HubRoom> rooms;
};

HubRoomsResult ListHubRooms(const std::filesystem::path& sysroot);

HubRoomsResult UpsertHubRoom(const std::filesystem::path& sysroot,
                             std::string_view scope,
                             std::string_view room_name,
                             std::string_view device_role,
                             std::int64_t now_unix);

HubRoomsResult DeleteHubRoom(const std::filesystem::path& sysroot, std::string_view scope);

}  // namespace plna::catalog
