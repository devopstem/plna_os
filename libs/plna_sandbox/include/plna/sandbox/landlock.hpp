#pragma once

#include <string>
#include <vector>

namespace plna::sandbox {

struct PathRule {
  std::string path;
  std::string access;  // rw | ro | ipc | none
};

// Applies Landlock FS rules. Requires NO_NEW_PRIVS already or sets it.
// Returns false if kernel lacks Landlock (caller may continue without).
bool ApplyLandlock(const std::vector<PathRule>& rules, std::string& error);

bool LandlockSupported();

// Store staging quarantine (ADR-013): RO on staging + publisher trust dirs.
// Intended for a verify worker before packaged install. Fail closed if
// Landlock unsupported when require_landlock=true.
bool ApplyStoreStagingLandlock(const std::string& staging_dir,
                               const std::string& publisher_trust_dir,
                               bool require_landlock,
                               std::string& error);

}  // namespace plna::sandbox
