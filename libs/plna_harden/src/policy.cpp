#include "plna/harden/policy.hpp"

#include <array>

namespace plna::harden {
namespace {

constexpr std::array<std::string_view, 10> kOemRestricted = {
    "plna.permission.VOICE_RAW",
    "plna.permission.SYSTEM_ALERT",
    "plna.permission.SYSTEM_UPDATE",
    "plna.permission.NETWORK_ADMIN",
    "plna.permission.KIOSK_EXIT",
    "plna.permission.GPIO_CONTROL",
    "plna.permission.DATA_EXPORT",
    // Hub catalog mutate / packaged install via plna-stored (ADR-013).
    "plna.permission.STORE_WRITE",
    // Hub enroll mint/consume via securityd (ADR-011) — never app seed access.
    "plna.permission.ENROLL_MINT",
    "plna.permission.ENROLL_CONSUME",
};

}

bool IsOemRestrictedPermission(std::string_view perm) {
  for (auto p : kOemRestricted) {
    if (p == perm)
      return true;
  }
  return false;
}

bool OemPermAllowedForPackage(std::string_view package, std::string_view perm) {
  // Hub admin console only: store mutate + OTA + enroll mint (securityd).
  if (package != "com.plna.hub.dashboard")
    return false;
  return perm == "plna.permission.STORE_WRITE" || perm == "plna.permission.SYSTEM_UPDATE" ||
         perm == "plna.permission.ENROLL_MINT";
}

std::string CheckMintPermissions(const std::vector<std::string>& perms, bool oem_allow) {
  if (oem_allow)
    return {};
  for (const auto& p : perms) {
    if (IsOemRestrictedPermission(p)) {
      return "OEM-restricted permission denied without --oem-allow: " + p;
    }
  }
  return {};
}

bool PermissionRequiresPersistedEnroll(std::string_view perm) {
  // Room/actuator surface only — OOBE (NETWORK/CAMERA_SCAN) and Hub store mint stay open.
  static constexpr std::array<std::string_view, 5> kNeed = {
      "plna.permission.IOT_CONTROL",
      "plna.permission.IOT_MQTT",
      "plna.permission.GPIO_CONTROL",
      "plna.permission.SESSION_READ",
      "plna.permission.SESSION_WRITE",
  };
  for (auto p : kNeed) {
    if (p == perm)
      return true;
  }
  return false;
}

}  // namespace plna::harden
