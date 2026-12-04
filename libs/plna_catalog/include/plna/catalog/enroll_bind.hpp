#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include "plna/catalog/enroll.hpp"

// Runtime bind of actuators to signed enroll scope (ADR-011). Fail closed.
namespace plna::catalog {

struct EnrollBind {
  bool present = false;
  std::string scope;
  std::string device_role;
  std::int64_t exp = 0;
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

}  // namespace plna::catalog
