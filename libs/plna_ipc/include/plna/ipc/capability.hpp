#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace plna::ipc {

struct CapabilityToken {
  std::string id;
  std::string package;
  std::vector<std::string> permissions;
  std::uint64_t expires_unix = 0;
  std::string audience;  // service id or "plna.service.*"
};

// HMAC-SHA-512 over canonical JSON body (not length-extendable SHA concat).
std::string MintToken(const CapabilityToken& claims, std::string_view secret);
bool VerifyToken(std::string_view token, std::string_view secret, CapabilityToken& out_claims);
bool TokenAllows(const CapabilityToken& tok, std::string_view permission);

// Audience: exact match, or claims.audience == "plna.service.*" for any
// plna.service.* target.
bool AudienceAllows(std::string_view audience, std::string_view service);

// Router-owned method → permission map. Empty optional = unknown/deny.
std::optional<std::string> RequiredPermission(std::string_view service, std::string_view method);

// Shared secret for host scaffold (override via --secret / PLNA_IPC_SECRET).
std::string DefaultIpcSecret();

// Known scaffold default — demo/CI only. Production must set PLNA_IPC_SECRET.
inline constexpr std::string_view kScaffoldIpcSecret = "plna-dev-secret";

// True only when PLNA_DEMO is exactly "1" (never default-on).
bool DemoModeExact();

// Fail closed: scaffold secret allowed only under DemoModeExact().
bool ScaffoldIpcSecretAllowed(std::string_view secret);

// ipcd→broker hop MAC so apps cannot call *.sock directly.
std::string MintBackendGateway(std::string_view id,
                               std::string_view package,
                               std::string_view method,
                               std::string_view secret);
bool VerifyBackendGateway(std::string_view id,
                          std::string_view package,
                          std::string_view method,
                          std::string_view gateway,
                          std::string_view secret);

}  // namespace plna::ipc
