#include "plna/harden/policy.hpp"

#include <array>

namespace plna::harden {
namespace {

constexpr std::array<std::string_view, 7> kOemRestricted = {
    "plna.permission.VOICE_RAW",
    "plna.permission.SYSTEM_ALERT",
    "plna.permission.SYSTEM_UPDATE",
    "plna.permission.NETWORK_ADMIN",
    "plna.permission.KIOSK_EXIT",
    "plna.permission.GPIO_CONTROL",
    "plna.permission.DATA_EXPORT",
};

}  // namespace

bool IsOemRestrictedPermission(std::string_view perm) {
  for (auto p : kOemRestricted) {
    if (p == perm) return true;
  }
  return false;
}

std::string CheckMintPermissions(const std::vector<std::string>& perms,
                                 bool oem_allow) {
  if (oem_allow) return {};
  for (const auto& p : perms) {
    if (IsOemRestrictedPermission(p)) {
      return "OEM-restricted permission denied without --oem-allow: " + p;
    }
  }
  return {};
}

}  // namespace plna::harden
