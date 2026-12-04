#include "plna/catalog/enroll_bind.hpp"

#include <fstream>

#include <nlohmann/json.hpp>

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
    if (!j.contains("scope") || !j["scope"].is_string() ||
        j["scope"].get<std::string>().empty()) {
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
    *effective_scope =
        requested_scope.empty() ? "default" : std::string(requested_scope);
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

}  // namespace plna::catalog
