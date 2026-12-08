#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll.hpp"

// Runtime bind of actuators to signed enroll (ADR-011). Fail closed.
namespace plna::catalog {

struct EnrollBind {
  bool present = false;
  std::string scope;
  std::string device_role;
  std::int64_t exp = 0;
  std::vector<std::string> caps;
  std::string sig;
  nlohmann::json raw = nlohmann::json::object();
};

// Reads data/system/enroll.json. Missing file => present=false (unenrolled OK).
EnrollValidation LoadEnrollBind(const std::filesystem::path& sysroot,
                                EnrollBind* out);

// If enrolled: requested empty → enrolled scope; mismatch → DENIED.
// If exp <= now_unix when enrolled → DENIED.
EnrollValidation EnforceEnrollScope(const EnrollBind& bind,
                                    std::string_view requested_scope,
                                    std::int64_t now_unix,
                                    std::string* effective_scope);

// Fail closed: enroll must be present and caps must include
// iot.room.<scope> or iot.<scope>. Empty caps / !present → DENIED.
EnrollValidation EnforceEnrollIotCap(const EnrollBind& bind,
                                    std::string_view scope);

// Fail closed: enroll must be present and caps must include
// session.room.<scope> or session.<scope>. Empty caps / !present → DENIED.
EnrollValidation EnforceEnrollSessionCap(const EnrollBind& bind,
                                         std::string_view scope);

// Re-verify Ed25519 using data/system/enroll.hub.pub + persisted sig.
// Missing hub pub while enrolled with sig → DENIED.
EnrollValidation VerifyPersistedEnroll(const std::filesystem::path& sysroot,
                                       std::int64_t now_unix,
                                       EnrollBind* out);

// Compact signed profile for QR (no whitespace). Caller encodes to transport.
std::string EnrollQrPayload(const nlohmann::json& signed_profile);

}  // namespace plna::catalog
