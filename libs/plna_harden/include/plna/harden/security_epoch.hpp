#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace plna::harden {

struct EpochResult {
  bool ok = false;
  std::string error;
  std::int64_t watermark = 0;
};

// Per-package monotonic anti-rollback watermark (data/system/security_epoch.json).
std::int64_t GetPackageSecurityEpoch(const std::filesystem::path& sysroot,
                                     std::string_view package_id);

// Fail closed when package_epoch < stored watermark (missing field => 0).
EpochResult CheckPackageSecurityEpoch(const std::filesystem::path& sysroot,
                                      std::string_view package_id,
                                      std::int64_t package_epoch);

// After successful install: raise watermark to max(old, package_epoch).
EpochResult RaisePackageSecurityEpoch(const std::filesystem::path& sysroot,
                                      std::string_view package_id,
                                      std::int64_t package_epoch,
                                      std::int64_t now_unix);

}  // namespace plna::harden
