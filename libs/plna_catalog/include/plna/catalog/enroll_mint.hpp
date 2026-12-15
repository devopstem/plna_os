#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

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

}  // namespace plna::catalog
