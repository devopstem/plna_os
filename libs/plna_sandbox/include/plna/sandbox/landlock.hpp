#pragma once

#include <string>
#include <vector>

namespace plna::sandbox {

struct PathRule {
  std::string path;
  std::string access;  // rw | ro | none
};

// Applies Landlock FS rules. Requires NO_NEW_PRIVS already or sets it.
// Returns false if kernel lacks Landlock (caller may continue without).
bool ApplyLandlock(const std::vector<PathRule>& rules, std::string& error);

bool LandlockSupported();

}  // namespace plna::sandbox
