#pragma once

#include <string>
#include <vector>

namespace plna::harden {

struct CheckItem {
  std::string id;
  bool ok = false;
  std::string detail;
};

struct SelfCheckReport {
  bool ok = false;
  std::vector<CheckItem> items;
};

// Host-scaffold core integrity snapshot. Device images will add verity/TPM.
// require_assets: theme + publisher keys must exist (use with --device/--strict).
SelfCheckReport RunSelfCheck(const std::string& root,
                             bool require_assets = false);

}  // namespace plna::harden
