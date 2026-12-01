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

// Host-scaffold vs device integrity snapshot.
// require_assets (plna-init --strict/--device, securityd --require-assets):
//   theme, publisher keys, kiosk policy, attest dir, Landlock ABI,
//   mount_policy.json, and ro_manifest.sha512 must pass.
// Hierarchy always requires run/plna-ipc, run/plna-app-ipc, and data/system
// as distinct broker vs app IPC directories.
// Boot stamp contract (run/plna-init.boot), one key per line:
//   selfcheck=pass|fail
//   mode=host|device
//   strict=0|1
// If that file exists and contains selfcheck=fail while require_assets, the
// boot_contract check fails (fail closed). Software TPM is reported as a
// probe only — it is not an attestation quote.
SelfCheckReport RunSelfCheck(const std::string& root,
                             bool require_assets = false);

// True only when run/plna-init.boot exists, contains selfcheck=pass, and
// does not contain selfcheck=fail. detail explains a refusal.
bool BootSelfCheckPassed(const std::string& root, std::string& detail);

}
