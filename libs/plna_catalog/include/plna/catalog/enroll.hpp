#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>
 
namespace plna::catalog {

struct EnrollValidation {
  bool ok = false;
  std::string error;
};

// Structural validation only (schema shape + known device_role).
EnrollValidation ValidateEnrollProfile(const nlohmann::json& profile);

// Reject if exp missing or <= now_unix (fail closed).
EnrollValidation VerifyEnrollExpiry(const nlohmann::json& profile,
                                    std::int64_t now_unix);

// Canonical bytes signed by hub (profile without `sig`, sorted keys).
std::string EnrollCanonicalPayload(const nlohmann::json& profile);

// Sets profile["sig"] to base64(Ed25519). Returns false on crypto failure.
bool SignEnrollProfile(nlohmann::json& profile,
                       std::span<const uint8_t> private_seed32);

// Full gate: structure + expiry + Ed25519 over canonical payload.
EnrollValidation VerifyEnrollSigned(const nlohmann::json& profile,
                                    std::span<const uint8_t> public_key32,
                                    std::int64_t now_unix);

// Build an unsigned draft for hub mint (tests / tooling). Caller must sign.
nlohmann::json MakeEnrollDraft(std::string_view device_role,
                               std::string_view site_id,
                               std::string_view scope,
                               std::string_view room_name,
                               std::int64_t exp_unix);

bool DeviceRoleKnown(std::string_view role_id);

}
