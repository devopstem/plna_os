#include "plna/manifest/manifest.hpp"

#include <stdexcept>
#include <string_view>
#include <sys/utsname.h>

#include <nlohmann/json.hpp>

namespace plna::manifest {
namespace {

using json = nlohmann::json;

FilesystemRule ParseRule(const json& j) {
  return FilesystemRule{
      .path = j.at("path").get<std::string>(),
      .access = j.value("access", "none"),
  };
}

std::optional<std::string> NormalizeMachine(std::string_view machine) {
  if (machine == "x86_64" || machine == "amd64") {
    return std::string{"x86_64"};
  }
  if (machine == "aarch64" || machine == "arm64") {
    return std::string{"aarch64"};
  }
  return std::nullopt;
}

}  // namespace

Manifest Parse(const std::string& json_text) {
  json j = json::parse(json_text);
  Manifest m;
  m.plna_format = j.value("plna_format", 1);
  m.package = j.at("package").get<std::string>();
  m.version = j.at("version").get<std::string>();
  m.version_code = j.value("version_code", 0);
  m.min_security_epoch = j.value("min_security_epoch", static_cast<std::int64_t>(0));
  m.sdk_min = j.value("sdk_min", 1);
  m.sdk_target = j.value("sdk_target", m.sdk_min);
  m.runtime = j.value("runtime", "native");
  m.entry = j.at("entry").get<std::string>();
  if (j.contains("entry_native") && !j["entry_native"].is_null()) {
    m.entry_native = j["entry_native"].get<std::string>();
  }
  m.content_hash = j.at("content_hash").get<std::string>();
  m.publisher = j.value("publisher", "unknown");
  if (j.contains("abi") && !j["abi"].is_null()) {
    if (!j["abi"].is_string()) {
      m.abi = std::string{};
    } else {
      m.abi = j["abi"].get<std::string>();
    }
  }
  if (j.contains("permissions")) {
    m.permissions = j["permissions"].get<std::vector<std::string>>();
  }
  if (j.contains("filesystem_rules")) {
    for (const auto& r : j["filesystem_rules"]) {
      m.filesystem_rules.push_back(ParseRule(r));
    }
  }
  m.seccomp_profile = j.value("seccomp_profile", "PLNA_STRICT");
  m.mac_type = j.value("mac_type", "app_untrusted_t");
  if (j.contains("ipc_exports")) {
    m.ipc_exports = j["ipc_exports"].get<std::vector<std::string>>();
  }
  if (j.contains("ipc_imports")) {
    m.ipc_imports = j["ipc_imports"].get<std::vector<std::string>>();
  }
  if (j.contains("ui")) {
    const auto& u = j["ui"];
    m.ui.theme = u.value("theme", "glass_neon");
    if (u.contains("surfaces")) {
      m.ui.surfaces = u["surfaces"].get<std::vector<std::string>>();
    }
    m.ui.wayland_role = u.value("wayland_role", "application");
  }
  if (j.contains("resources")) {
    const auto& r = j["resources"];
    m.resources.memory_max_mb = r.value("memory_max_mb", 256);
    m.resources.cpu_weight = r.value("cpu_weight", 100);
    m.resources.gpu = r.value("gpu", "shared");
  }
  return m;
}

std::string SerializeCanonical(const Manifest& m) {
  json j;
  j["plna_format"] = m.plna_format;
  j["package"] = m.package;
  j["version"] = m.version;
  j["version_code"] = m.version_code;
  if (m.min_security_epoch > 0) {
    j["min_security_epoch"] = m.min_security_epoch;
  }
  j["sdk_min"] = m.sdk_min;
  j["sdk_target"] = m.sdk_target;
  j["runtime"] = m.runtime;
  j["entry"] = m.entry;
  if (m.entry_native) {
    j["entry_native"] = *m.entry_native;
  } else {
    j["entry_native"] = nullptr;
  }
  j["content_hash"] = m.content_hash;
  j["publisher"] = m.publisher;
  if (m.abi) {
    j["abi"] = *m.abi;
  }
  j["permissions"] = m.permissions;

  json rules = json::array();
  for (const auto& r : m.filesystem_rules) {
    rules.push_back({{"path", r.path}, {"access", r.access}});
  }
  j["filesystem_rules"] = rules;
  j["seccomp_profile"] = m.seccomp_profile;
  j["mac_type"] = m.mac_type;
  j["ipc_exports"] = m.ipc_exports;
  j["ipc_imports"] = m.ipc_imports;
  j["ui"] = {
      {"theme", m.ui.theme},
      {"surfaces", m.ui.surfaces},
      {"wayland_role", m.ui.wayland_role},
  };
  j["resources"] = {
      {"memory_max_mb", m.resources.memory_max_mb},
      {"cpu_weight", m.resources.cpu_weight},
      {"gpu", m.resources.gpu},
  };

  // Deterministic key order via nlohmann::ordered... we use dump with sorted keys.
  return j.dump(-1, ' ', false, json::error_handler_t::strict);
}

std::string ContentHashHex(const Manifest& m) {
  constexpr std::string_view prefix = "sha512:";
  if (m.content_hash.rfind(prefix, 0) == 0) {
    return m.content_hash.substr(prefix.size());
  }
  return m.content_hash;
}

std::vector<ValidationError> Validate(const Manifest& m) {
  std::vector<ValidationError> errs;
  if (m.plna_format != 1) {
    errs.push_back({"plna_format", "only format 1 is supported"});
  }
  if (m.package.empty() || m.package.find(' ') != std::string::npos) {
    errs.push_back({"package", "invalid package id"});
  }
  if (m.entry.empty()) {
    errs.push_back({"entry", "entry is required"});
  }
  if (m.runtime != "native" && m.runtime != "art") {
    errs.push_back({"runtime", "must be native or art"});
  }
  if (ContentHashHex(m).size() != 128) {
    errs.push_back({"content_hash", "expected sha512 hex (128 chars)"});
  }
  if (m.abi) {
    const auto& abi = *m.abi;
    if (abi != "x86_64" && abi != "aarch64" && abi != "any") {
      errs.push_back({"abi", "must be x86_64, aarch64, or any"});
    }
  }
  for (const auto& r : m.filesystem_rules) {
    if (r.access != "rw" && r.access != "ro" && r.access != "none") {
      errs.push_back({"filesystem_rules", "access must be rw|ro|none"});
    }
  }
  return errs;
}

std::optional<std::string> HostAbi() {
  utsname name{};
  if (::uname(&name) == 0) {
    // Successful uname with an unknown machine stays unknown (fail closed).
    return NormalizeMachine(name.machine);
  }
#if defined(__x86_64__) || defined(_M_X64)
  return std::string{"x86_64"};
#elif defined(__aarch64__) || defined(_M_ARM64)
  return std::string{"aarch64"};
#else
  return std::nullopt;
#endif
}

bool AbiAllowsInstall(const std::optional<std::string>& package_abi,
                      const std::optional<std::string>& host_abi) {
  if (!package_abi) {
    return true;
  }
  if (*package_abi == "any") {
    return true;
  }
  if (*package_abi != "x86_64" && *package_abi != "aarch64") {
    return false;
  }
  if (!host_abi || host_abi->empty()) {
    return false;
  }
  return *package_abi == *host_abi;
}

}  // namespace plna::manifest
