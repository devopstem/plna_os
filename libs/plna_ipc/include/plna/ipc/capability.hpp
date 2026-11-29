#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace plna::ipc {

struct CapabilityToken {
  std::string id;
  std::string package;
  std::vector<std::string> permissions;
  std::uint64_t expires_unix = 0;
  std::string audience;  // service id
};

// Host-side prototype: opaque HMAC-like token string (not production KMS).
std::string MintToken(const CapabilityToken& claims, std::string_view secret);
bool VerifyToken(std::string_view token,
                 std::string_view secret,
                 CapabilityToken& out_claims);
bool TokenAllows(const CapabilityToken& tok, std::string_view permission);

}  // namespace plna::ipc
