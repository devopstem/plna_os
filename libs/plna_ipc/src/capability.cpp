#include "plna/ipc/capability.hpp"

#include <chrono>
#include <sstream>
#include <stdexcept>

#include <nlohmann/json.hpp>

#include "plna/crypto/hash.hpp"

namespace plna::ipc {
namespace {

using json = nlohmann::json;

std::string HmacLike(std::string_view body, std::string_view secret) {
  std::string material;
  material.reserve(body.size() + secret.size() + 1);
  material.append(secret);
  material.push_back('|');
  material.append(body);
  const auto* p = reinterpret_cast<const uint8_t*>(material.data());
  return plna::crypto::Sha512Hex(std::span<const uint8_t>(p, material.size()));
}

}  // namespace

std::string MintToken(const CapabilityToken& claims, std::string_view secret) {
  json j;
  j["id"] = claims.id;
  j["package"] = claims.package;
  j["permissions"] = claims.permissions;
  j["expires_unix"] = claims.expires_unix;
  j["audience"] = claims.audience;
  const std::string body = j.dump();
  const std::string mac = HmacLike(body, secret);
  // Use '.' only as final separator — package ids contain dots.
  return body + "." + mac;
}

bool VerifyToken(std::string_view token,
                 std::string_view secret,
                 CapabilityToken& out_claims) {
  const auto dot = token.rfind('.');
  if (dot == std::string_view::npos || dot == 0 || dot + 1 >= token.size()) {
    return false;
  }
  const auto body = token.substr(0, dot);
  const auto mac = token.substr(dot + 1);
  if (HmacLike(body, secret) != mac) {
    return false;
  }
  json j = json::parse(std::string(body));
  out_claims.id = j.at("id").get<std::string>();
  out_claims.package = j.at("package").get<std::string>();
  out_claims.permissions = j.at("permissions").get<std::vector<std::string>>();
  out_claims.expires_unix = j.at("expires_unix").get<std::uint64_t>();
  out_claims.audience = j.value("audience", "");

  const auto now = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  return out_claims.expires_unix > now;
}

bool TokenAllows(const CapabilityToken& tok, std::string_view permission) {
  for (const auto& p : tok.permissions) {
    if (p == permission) {
      return true;
    }
  }
  return false;
}

}  // namespace plna::ipc
