#include "plna/catalog/enroll_bind.hpp"

#include <fstream>

#include "plna/catalog/enroll_mint.hpp"
#include "plna/crypto/ed25519.hpp"

namespace plna::catalog {
namespace fs = std::filesystem;

EnrollValidation LoadEnrollBind(const fs::path& sysroot, EnrollBind* out) {
  EnrollValidation v;
  if (!out) {
    v.error = "out required";
    return v;
  }
  *out = EnrollBind{};
  const auto path = sysroot / "data" / "system" / "enroll.json";
  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) {
    v.ok = true;
    return v;
  }
  std::ifstream in(path);
  if (!in) {
    v.error = "cannot read enroll.json";
    return v;
  }
  try {
    const auto j = nlohmann::json::parse(in);
    if (!j.contains("scope") || !j["scope"].is_string() || j["scope"].get<std::string>().empty()) {
      v.error = "enroll.json missing scope";
      return v;
    }
    if (!j.contains("exp") || !j["exp"].is_number_integer()) {
      v.error = "enroll.json missing exp";
      return v;
    }
    out->present = true;
    out->scope = j["scope"].get<std::string>();
    out->device_role = j.value("device_role", "");
    out->exp = j["exp"].get<std::int64_t>();
    out->sig = j.value("sig", "");
    out->raw = j;
    if (j.contains("caps") && j["caps"].is_array()) {
      for (const auto& c : j["caps"]) {
        if (c.is_string())
          out->caps.push_back(c.get<std::string>());
      }
    }
  } catch (const std::exception& ex) {
    v.error = std::string("enroll.json: ") + ex.what();
    return v;
  }
  v.ok = true;
  return v;
}

EnrollValidation EnforceEnrollScope(const EnrollBind& bind,
                                    std::string_view requested_scope,
                                    std::int64_t now_unix,
                                    std::string* effective_scope) {
  EnrollValidation v;
  if (!effective_scope) {
    v.error = "effective_scope required";
    return v;
  }
  if (!bind.present) {
    *effective_scope = requested_scope.empty() ? "default" : std::string(requested_scope);
    v.ok = true;
    return v;
  }
  if (bind.exp <= now_unix) {
    v.error = "enroll expired";
    return v;
  }
  if (!requested_scope.empty() && requested_scope != bind.scope) {
    v.error = "DENIED: scope not bound to enroll";
    return v;
  }
  *effective_scope = bind.scope;
  v.ok = true;
  return v;
}

EnrollValidation EnforceEnrollIotCap(const EnrollBind& bind, std::string_view scope) {
  // Same bar as session: no enroll / empty caps → DENIED (door/relay must not
  // fail-open on blank or legacy mint without iot.* caps).
  EnrollValidation v;
  if (!bind.present) {
    v.error = "DENIED: enroll required for iot";
    return v;
  }
  if (bind.caps.empty()) {
    v.error = "DENIED: missing iot cap for scope";
    return v;
  }
  const std::string need_room = "iot.room." + std::string(scope);
  const std::string need_iot = "iot." + std::string(scope);
  for (const auto& c : bind.caps) {
    if (c == need_room || c == need_iot) {
      v.ok = true;
      return v;
    }
  }
  v.error = "DENIED: missing iot cap for scope";
  return v;
}

EnrollValidation EnforceEnrollSessionCap(const EnrollBind& bind, std::string_view scope) {
  // Stricter than IoT: session control always needs an explicit cap when
  // enrolled. Callers that allow unenrolled lab use must gate that themselves
  // (e.g. datad + PLNA_DEMO=1) — this helper never fail-opens.
  EnrollValidation v;
  if (!bind.present) {
    v.error = "DENIED: enroll required for session";
    return v;
  }
  if (bind.caps.empty()) {
    v.error = "DENIED: missing session cap for scope";
    return v;
  }
  const std::string need_room = "session.room." + std::string(scope);
  const std::string need_session = "session." + std::string(scope);
  for (const auto& c : bind.caps) {
    if (c == need_room || c == need_session) {
      v.ok = true;
      return v;
    }
  }
  v.error = "DENIED: missing session cap for scope";
  return v;
}

EnrollValidation VerifyPersistedEnroll(const fs::path& sysroot,
                                       std::int64_t now_unix,
                                       EnrollBind* out) {
  EnrollValidation v = LoadEnrollBind(sysroot, out);
  if (!v.ok)
    return v;
  if (!out->present) {
    v.ok = true;
    return v;
  }
  const auto pub_path = sysroot / "data" / "system" / "enroll.hub.pub";
  std::error_code ec;
  if (!fs::is_regular_file(pub_path, ec)) {
    v.ok = false;
    v.error = "enroll.hub.pub missing (cannot re-verify)";
    return v;
  }
  std::vector<uint8_t> pub;
  if (!plna::crypto::LoadPublicKeyRaw(pub_path.string(), pub) || pub.size() != 32) {
    v.ok = false;
    v.error = "enroll.hub.pub invalid";
    return v;
  }
  if (out->sig.empty() || out->sig == "UNSIGNED") {
    v.ok = false;
    v.error = "enroll signature missing for re-verify";
    return v;
  }
  // Local-only metadata must not enter the signed canonical payload.
  nlohmann::json profile = out->raw;
  profile.erase("enrolled_at");
  profile.erase("device_pub");
  auto signed_ok = VerifyEnrollSigned(profile, pub, now_unix);
  if (!signed_ok.ok)
    return signed_ok;
  // Site enroll epoch watermark (lost-Hub Step 1): stale mint → DENIED caps.
  return CheckSiteEnrollEpoch(sysroot, profile);
}

std::string EnrollQrPayload(const nlohmann::json& signed_profile) {
  return signed_profile.dump(-1, ' ', false, nlohmann::json::error_handler_t::strict);
}

}  // namespace plna::catalog
