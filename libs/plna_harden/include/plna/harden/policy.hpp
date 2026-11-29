#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace plna::harden {

// Permissions that must not be minted for ordinary .plna apps.
bool IsOemRestrictedPermission(std::string_view perm);

// Returns empty if all perms are allowed for normal mint; otherwise error text.
std::string CheckMintPermissions(const std::vector<std::string>& perms,
                                 bool oem_allow);

}  // namespace plna::harden
