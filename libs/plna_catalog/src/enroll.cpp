#include "plna/catalog/enroll.hpp"

#include <functional>
#include <map>
#include <regex>

#include "plna/catalog/enroll_mint.hpp"
#include "plna/crypto/base64.hpp"
#include "plna/crypto/ed25519.hpp"

namespace plna::catalog {
namespace {

// Mirror schemas/device_roles.catalog.json — CI cross-checks.
constexpr const char* kRoles[] = {
    "site.hub",
    "club.room",
    "club.controller",
    "retail.merchandiser",
    "retail.pos",
    "retail.self_checkout",
    "home.zone",
    "hospitality.room",
    "education.lab",
    "logistics.dock",
    "enterprise.kiosk",
};

const std::regex kRoleRe("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$");
const std::regex kPkgRe("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$");
const std::regex kShaRe("^[a-f0-9]{64}$");
const std::regex kCapRe("^[a-z][a-z0-9_.-]*$");

bool IsPersistKey(std::string_view k) {
  return k == "lang" || k == "theme" || k == "site_id" || k == "scope" || k == "device_role" ||
         k == "room_name" || k == "domain";
}

bool DomainKnown(std::string_view d) {
  constexpr const char* kDomains[] = {"game_club",
                                      "retail",
                                      "retail_sco",
                                      "smart_home",
                                      "hospitality",
                                      "education",
                                      "logistics",
                                      "enterprise_kiosk"};
  for (const char* x : kDomains) {
    if (d == x)
      return true;
  }
  return false;
}

}  // namespace

bool DeviceRoleKnown(std::string_view role_id) {
  for (const char* r : kRoles) {
    if (role_id == r)
      return true;
  }
  return false;
}

EnrollValidation ValidateEnrollProfile(const nlohmann::json& profile) {
  EnrollValidation v;
  if (!profile.is_object()) {
    v.error = "enroll must be object";
    return v;
  }
  if (profile.value("plna_enroll_format", 0) != 1) {
    v.error = "plna_enroll_format must be 1";
    return v;
  }
  if (!profile.contains("device_role") || !profile["device_role"].is_string()) {
    v.error = "device_role required";
    return v;
  }
  const auto role = profile["device_role"].get<std::string>();
  if (!std::regex_match(role, kRoleRe) || !DeviceRoleKnown(role)) {
    v.error = "unknown or invalid device_role";
    return v;
  }
  for (const char* req : {"site_id", "scope", "sig"}) {
    if (!profile.contains(req) || !profile[req].is_string() ||
        profile[req].get<std::string>().empty()) {
      v.error = std::string(req) + " required";
      return v;
    }
  }
  if (!profile.contains("exp") || !profile["exp"].is_number_integer()) {
    v.error = "exp required (unix int)";
    return v;
  }
  if (profile["exp"].get<std::int64_t>() < 1) {
    v.error = "exp invalid";
    return v;
  }
  // Hub-minted terminal roles require one-time nonce (site.hub claim exempt).
  {
    const auto nv = RequireHubMintNonce(profile);
    if (!nv.ok)
      return nv;
  }
  if (!profile.contains("apps") || !profile["apps"].is_array()) {
    v.error = "apps array required";
    return v;
  }
  for (const auto& app : profile["apps"]) {
    if (!app.is_object()) {
      v.error = "app entry must be object";
      return v;
    }
    for (const char* f : {"id", "version", "url", "sha256", "publisher"}) {
      if (!app.contains(f) || !app[f].is_string() || app[f].get<std::string>().empty()) {
        v.error = std::string("app.") + f + " required";
        return v;
      }
    }
    const auto id = app["id"].get<std::string>();
    const auto sha = app["sha256"].get<std::string>();
    if (!std::regex_match(id, kPkgRe)) {
      v.error = "invalid app id";
      return v;
    }
    if (!std::regex_match(sha, kShaRe)) {
      v.error = "invalid app sha256";
      return v;
    }
    const auto url = app["url"].get<std::string>();
    // Fail closed: only hub scheme or https to site hub — no file:// / http.
    if (url.rfind("plna://hub/", 0) != 0 && url.rfind("https://", 0) != 0) {
      v.error = "app url must be plna://hub/… or https://";
      return v;
    }
  }
  if (profile.contains("domain")) {
    if (!profile["domain"].is_string() || !DomainKnown(profile["domain"].get<std::string>())) {
      v.error = "unknown or invalid domain";
      return v;
    }
  }
  if (profile.contains("persist")) {
    if (!profile["persist"].is_array()) {
      v.error = "persist must be array";
      return v;
    }
    for (const auto& p : profile["persist"]) {
      if (!p.is_string() || !IsPersistKey(p.get<std::string>())) {
        v.error = "invalid persist key";
        return v;
      }
    }
  }
  if (profile.contains("caps")) {
    if (!profile["caps"].is_array()) {
      v.error = "caps must be array";
      return v;
    }
    for (const auto& c : profile["caps"]) {
      if (!c.is_string() || !std::regex_match(c.get<std::string>(), kCapRe)) {
        v.error = "invalid cap";
        return v;
      }
    }
  }
  v.ok = true;
  return v;
}

EnrollValidation VerifyEnrollExpiry(const nlohmann::json& profile, std::int64_t now_unix) {
  EnrollValidation v = ValidateEnrollProfile(profile);
  if (!v.ok)
    return v;
  const auto exp = profile["exp"].get<std::int64_t>();
  if (exp <= now_unix) {
    v.ok = false;
    v.error = "enroll expired";
    return v;
  }
  return v;
}

nlohmann::json MakeEnrollDraft(std::string_view device_role,
                               std::string_view site_id,
                               std::string_view scope,
                               std::string_view room_name,
                               std::int64_t exp_unix) {
  return nlohmann::json{
      {"plna_enroll_format", 1},
      {"device_role", std::string(device_role)},
      {"site_id", std::string(site_id)},
      {"scope", std::string(scope)},
      {"room_name", std::string(room_name)},
      {"persist", {"lang", "theme", "site_id", "scope", "device_role"}},
      {"apps", nlohmann::json::array()},
      {"caps",
       nlohmann::json::array(
           {"iot.room." + std::string(scope), "session.room." + std::string(scope)})},
      {"exp", exp_unix},
      {"sig", "UNSIGNED"},
  };
}

std::string EnrollCanonicalPayload(const nlohmann::json& profile) {
  std::function<nlohmann::json(const nlohmann::json&)> sort_keys;
  sort_keys = [&](const nlohmann::json& in) -> nlohmann::json {
    if (in.is_object()) {
      std::map<std::string, nlohmann::json> ordered;
      for (auto it = in.begin(); it != in.end(); ++it) {
        // Hub + recovery attest signatures are both outside the signed body.
        if (it.key() == "sig" || it.key() == "recovery_sig")
          continue;
        ordered.emplace(it.key(), sort_keys(it.value()));
      }
      nlohmann::json out = nlohmann::json::object();
      for (auto& [k, v] : ordered)
        out[k] = std::move(v);
      return out;
    }
    if (in.is_array()) {
      nlohmann::json out = nlohmann::json::array();
      for (const auto& e : in)
        out.push_back(sort_keys(e));
      return out;
    }
    return in;
  };
  return sort_keys(profile).dump(-1, ' ', false, nlohmann::json::error_handler_t::strict);
}

bool SignEnrollProfile(nlohmann::json& profile, std::span<const uint8_t> private_seed32) {
  if (private_seed32.size() != 32)
    return false;
  const auto payload = EnrollCanonicalPayload(profile);
  try {
    const auto sig = plna::crypto::SignEd25519(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
        private_seed32);
    if (sig.size() != 64)
      return false;
    profile["sig"] = plna::crypto::Base64Encode(sig);
    return true;
  } catch (...) {
    return false;
  }
}

EnrollValidation VerifyEnrollSigned(const nlohmann::json& profile,
                                    std::span<const uint8_t> public_key32,
                                    std::int64_t now_unix) {
  EnrollValidation v = VerifyEnrollExpiry(profile, now_unix);
  if (!v.ok)
    return v;
  if (public_key32.size() != 32) {
    v.ok = false;
    v.error = "hub public key required";
    return v;
  }
  const auto sig_b64 = profile.value("sig", "");
  if (sig_b64.empty() || sig_b64 == "UNSIGNED") {
    v.ok = false;
    v.error = "enroll signature missing";
    return v;
  }
  std::vector<uint8_t> sig;
  try {
    sig = plna::crypto::Base64Decode(sig_b64);
  } catch (...) {
    v.ok = false;
    v.error = "enroll signature corrupt";
    return v;
  }
  if (sig.size() != 64) {
    v.ok = false;
    v.error = "enroll signature length";
    return v;
  }
  const auto payload = EnrollCanonicalPayload(profile);
  const bool good = plna::crypto::VerifyEd25519(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
      sig,
      public_key32);
  if (!good) {
    v.ok = false;
    v.error = "enroll signature invalid";
    return v;
  }
  return v;
}

}  // namespace plna::catalog
