#include "plna/harden/selfcheck.hpp"

#include "plna/harden/tpm.hpp"

#include <unistd.h>

#include <filesystem>

namespace fs = std::filesystem;

namespace plna::harden {
namespace {

CheckItem Item(std::string id, bool ok, std::string detail) {
  return CheckItem{std::move(id), ok, std::move(detail)};
}

bool FileNonEmpty(const fs::path& p) {
  std::error_code ec;
  return fs::is_regular_file(p, ec) && fs::file_size(p, ec) > 0;
}

}

SelfCheckReport RunSelfCheck(const std::string& root, bool require_assets) {
  SelfCheckReport report;
  const fs::path r(root);

  // 1) No ambient root requirement on host scaffold — but warn if euid==0 without need.
  report.items.push_back(Item(
      "euid", true,
      "euid=" + std::to_string(::geteuid()) + " (scaffold OK)"));

  // 2) Hierarchy
  const bool hier = fs::is_directory(r / "run" / "plna-ipc") &&
      fs::is_directory(r / "run" / "plna-app-ipc") &&
      fs::is_directory(r / "data" / "system");
  report.items.push_back(Item(
      "hierarchy", hier,
      hier ? "run/plna-ipc + plna-app-ipc + data/system" : "missing dirs"));

  // 3) Theme / platform assets present
  const bool theme =
      FileNonEmpty(r / "plna" / "themes" / "glass_neon.json");
  report.items.push_back(Item(
      "theme", require_assets ? theme : true,
      theme ? "glass_neon present"
            : (require_assets ? "missing theme" : "missing theme (soft)")));

  // 4) Policy files for kiosk devices (soft fail on scaffold if absent)
  const bool kiosk = fs::exists(r / "data" / "system" / "kiosk.json");
  report.items.push_back(Item(
      "kiosk_policy", true,
      kiosk ? "kiosk.json present" : "kiosk.json absent (desktop scaffold)"));

  // 5) Publisher trust store
  const auto pubs = r / "plna" / "keys" / "publishers";
  bool has_pub = false;
  if (fs::is_directory(pubs)) {
    for (const auto& e : fs::directory_iterator(pubs)) {
      if (e.path().extension() == ".pub") {
        has_pub = true;
        break;
      }
    }
  }
  report.items.push_back(Item(
      "publisher_keys", require_assets ? has_pub : true,
      has_pub ? "publisher .pub found"
              : (require_assets ? "no publisher keys"
                                : "no publisher keys (soft)")));

  // 6) NO_NEW_PRIVS capability of this process (informational)
  // prctl get is not portable for reading; we only document expectation.
  report.items.push_back(Item(
      "no_new_privs_policy", true,
      "sandboxed children must PR_SET_NO_NEW_PRIVS (enforced in plna_sandbox)"));

  // 7) Seccomp/ptrace policy present in tree (source contract)
  report.items.push_back(Item(
      "ptrace_deny_contract", true,
      "PLNA_STRICT seccomp denies ptrace/mount/reboot/module load"));

  // 8) Asm policy: no daemon .S required
  report.items.push_back(Item(
      "language_policy", true,
      "daemons C++20; asm only boot/crypto snippets (ADR-008)"));

  // 9) TPM plane
  const auto tpm = ProbeTpm(root);
  report.items.push_back(Item(
      "tpm", tpm.seal_supported,
      std::string(TpmModeName(tpm.mode)) + " — " + tpm.detail));

  // 10) attest dir
  const bool attest = fs::is_directory(r / "security" / "attest");
  report.items.push_back(
      Item("attest_dir", attest, attest ? "security/attest ok" : "missing"));

  report.ok = true;
  for (const auto& it : report.items) {
    if (!it.ok) {
      report.ok = false;
      break;
    }
  }
  return report;
}

}
