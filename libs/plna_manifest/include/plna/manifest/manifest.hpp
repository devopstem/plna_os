#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace plna::manifest {

struct FilesystemRule {
  std::string path;
  std::string access;  // rw | ro | none
};

struct UiInfo {
  std::string theme;
  std::vector<std::string> surfaces;
  std::string wayland_role;
};

struct Resources {
  int memory_max_mb = 256;
  int cpu_weight = 100;
  std::string gpu = "shared";
};

struct Manifest {
  int plna_format = 1;
  std::string package;
  std::string version;
  int version_code = 0;
  int sdk_min = 1;
  int sdk_target = 1;
  std::string runtime;  // art | native
  std::string entry;
  std::optional<std::string> entry_native;
  std::string content_hash;  // sha512:<hex>
  std::string publisher;
  std::vector<std::string> permissions;
  std::vector<FilesystemRule> filesystem_rules;
  std::string seccomp_profile = "PLNA_STRICT";
  std::string mac_type = "app_untrusted_t";
  std::vector<std::string> ipc_exports;
  std::vector<std::string> ipc_imports;
  UiInfo ui;
  Resources resources;
};

Manifest Parse(const std::string& json_text);
std::string SerializeCanonical(const Manifest& m);
std::string ContentHashHex(const Manifest& m);  // strips sha512: prefix

struct ValidationError {
  std::string field;
  std::string message;
};

std::vector<ValidationError> Validate(const Manifest& m);

}  // namespace plna::manifest
