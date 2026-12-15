#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace plna::harden {

// Permissions that must not be minted for ordinary .plna apps.
bool IsOemRestrictedPermission(std::string_view perm);

// Narrow spawn exception. True only for package com.plna.hub.dashboard and
// STORE_WRITE or SYSTEM_UPDATE. Every other pair is false (fail closed).
bool OemPermAllowedForPackage(std::string_view package, std::string_view perm);

// Returns empty if all perms are allowed for normal mint; otherwise error text.
std::string CheckMintPermissions(const std::vector<std::string>& perms, bool oem_allow);

// Device-scoped actuators / store / session: ipcd must re-verify persisted enroll
// (sig + hub pub) before forwarding. OOBE-friendly perms (NETWORK, CAMERA_SCAN, …) stay open.
bool PermissionRequiresPersistedEnroll(std::string_view perm);

}  // namespace plna::harden
