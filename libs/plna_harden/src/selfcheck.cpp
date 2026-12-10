#include "plna/harden/selfcheck.hpp"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <linux/landlock.h>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "plna/harden/ro_attest.hpp"
#include "plna/harden/tpm.hpp"

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif

#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

namespace fs = std::filesystem;

namespace plna::harden {
namespace {

CheckItem Item(std::string id, bool ok, std::string detail) {
  return CheckItem{std::move(id), ok, std::move(detail)};
}

bool FileNonEmpty(const fs::path& p) {
  std::error_code ec;
  if (!fs::is_regular_file(p, ec) || ec)
    return false;
  const auto sz = fs::file_size(p, ec);
  return !ec && sz > 0;
}

std::string TrimCopy(std::string s) {
  while (!s.empty() && (s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
    s.pop_back();
  }
  std::size_t i = 0;
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
    ++i;
  if (i > 0)
    s.erase(0, i);
  return s;
}

// run/plna-init.boot contract written by plna-init:
//   selfcheck=pass|fail
//   mode=host|device
//   strict=0|1
struct BootStampView {
  bool present = false;
  bool unreadable = false;
  bool saw_pass = false;
  bool saw_fail = false;
  std::string mode;
  std::string strict;
};

BootStampView LoadBootStamp(const fs::path& root) {
  BootStampView st;
  const auto path = root / "run" / "plna-init.boot";
  std::error_code ec;
  if (!fs::is_regular_file(path, ec) || ec)
    return st;
  std::ifstream in(path);
  if (!in) {
    st.present = true;
    st.unreadable = true;
    return st;
  }
  st.present = true;
  std::string line;
  while (std::getline(in, line)) {
    line = TrimCopy(std::move(line));
    if (line == "selfcheck=pass")
      st.saw_pass = true;
    else if (line == "selfcheck=fail")
      st.saw_fail = true;
    else if (line.rfind("mode=", 0) == 0)
      st.mode = line.substr(5);
    else if (line.rfind("strict=", 0) == 0)
      st.strict = line.substr(7);
  }
  return st;
}

std::string DescribeStamp(const BootStampView& st) {
  std::string d = "run/plna-init.boot: selfcheck=pass|fail, mode=host|device, strict=0|1";
  if (!st.present) {
    d += "; no stamp yet";
    return d;
  }
  if (st.unreadable) {
    d += "; unreadable";
    return d;
  }
  d += "; stamp selfcheck=";
  if (st.saw_fail)
    d += "fail";
  else if (st.saw_pass)
    d += "pass";
  else
    d += "missing";
  if (!st.mode.empty())
    d += " mode=" + st.mode;
  if (!st.strict.empty())
    d += " strict=" + st.strict;
  return d;
}

// Same probe as plna::sandbox::LandlockSupported, inlined so plna_harden
// does not link plna_sandbox. ABI >= 1 means the kernel accepts the syscall.
int ProbeLandlockAbi() {
  errno = 0;
  const long rc =
      ::syscall(__NR_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (rc < 0)
    return -1;
  return static_cast<int>(rc);
}

bool ReadSelfExe(std::string& path) {
  char buf[4096];
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0)
    return false;
  path.assign(buf, static_cast<std::size_t>(n));
  return true;
}

// Distinct directories: not the same inode (symlink or bind to one path fails).
bool AppIpcIsolated(const fs::path& broker, const fs::path& app, std::string& detail) {
  struct stat sa{};
  struct stat sb{};
  if (::stat(broker.c_str(), &sa) != 0 || !S_ISDIR(sa.st_mode)) {
    detail = "missing run/plna-ipc";
    return false;
  }
  if (::stat(app.c_str(), &sb) != 0 || !S_ISDIR(sb.st_mode)) {
    detail = "missing run/plna-app-ipc";
    return false;
  }
  if (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino) {
    detail = "plna-ipc and plna-app-ipc are the same directory";
    return false;
  }
  detail = "plna-ipc and plna-app-ipc are distinct directories";
  return true;
}

bool PublisherKeyPresent(const fs::path& pubs) {
  std::error_code ec;
  if (!fs::is_directory(pubs, ec) || ec)
    return false;
  for (const auto& e :
       fs::directory_iterator(pubs, fs::directory_options::skip_permission_denied)) {
    if (e.path().extension() != ".pub")
      continue;
    if (!e.is_regular_file(ec) || ec)
      continue;
    const auto sz = e.file_size(ec);
    if (!ec && sz > 0)
      return true;
  }
  return false;
}

}  // namespace

bool BootSelfCheckPassed(const std::string& root, std::string& detail) {
  const auto st = LoadBootStamp(root);
  if (!st.present) {
    detail = "missing run/plna-init.boot";
    return false;
  }
  if (st.unreadable) {
    detail = "unreadable run/plna-init.boot";
    return false;
  }
  // Fail closed if a fail line is present, even alongside selfcheck=pass.
  if (st.saw_fail || !st.saw_pass) {
    detail = st.saw_fail ? "selfcheck=fail" : "stamp missing selfcheck=pass";
    return false;
  }
  detail = "selfcheck=pass";
  return true;
}

SelfCheckReport RunSelfCheck(const std::string& root, bool require_assets) {
  SelfCheckReport report;
  const fs::path r(root);
  std::error_code ec;

  // Observed identity. Not a privilege gate — records who booted.
  std::string exe;
  const bool have_exe = ReadSelfExe(exe);
  {
    std::string detail = "euid=" + std::to_string(::geteuid());
    if (have_exe)
      detail += " exe=" + exe;
    else
      detail += require_assets ? " exe unreadable" : " exe unreadable (soft)";
    report.items.push_back(Item("euid", have_exe || !require_assets, std::move(detail)));
  }

  const bool hier = fs::is_directory(r / "run" / "plna-ipc", ec) &&
                    fs::is_directory(r / "run" / "plna-app-ipc", ec) &&
                    fs::is_directory(r / "data" / "system", ec);
  report.items.push_back(
      Item("hierarchy", hier, hier ? "run/plna-ipc + plna-app-ipc + data/system" : "missing dirs"));

  std::string iso_detail;
  const bool isolated =
      AppIpcIsolated(r / "run" / "plna-ipc", r / "run" / "plna-app-ipc", iso_detail);
  report.items.push_back(Item("app_ipc_isolated", isolated, iso_detail));

  const bool theme = FileNonEmpty(r / "plna" / "themes" / "glass_neon.json");
  report.items.push_back(Item(
      "theme",
      require_assets ? theme : true,
      theme ? "glass_neon present" : (require_assets ? "missing theme" : "missing theme (soft)")));

  const bool kiosk = FileNonEmpty(r / "data" / "system" / "kiosk.json");
  report.items.push_back(
      Item("kiosk_policy",
           require_assets ? kiosk : true,
           kiosk ? "kiosk.json present"
                 : (require_assets ? "missing kiosk.json" : "kiosk.json absent (scaffold soft)")));

  const bool has_pub = PublisherKeyPresent(r / "plna" / "keys" / "publishers");
  report.items.push_back(
      Item("publisher_keys",
           require_assets ? has_pub : true,
           has_pub ? "publisher .pub found"
                   : (require_assets ? "no publisher keys" : "no publisher keys (soft)")));

  // Kernel feature the sandbox relies on. Value 0 means this process has not
  // set it; children still must PR_SET_NO_NEW_PRIVS inside plna_sandbox.
  {
    errno = 0;
    const int nnp = ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    const bool supported = nnp >= 0;
    std::string detail;
    if (supported) {
      detail = "PR_GET_NO_NEW_PRIVS=" + std::to_string(nnp) +
               " (kernel support present; sandbox sets PR_SET_NO_NEW_PRIVS)";
    } else if (require_assets) {
      detail = std::string("PR_GET_NO_NEW_PRIVS failed: ") + std::strerror(errno);
    } else {
      detail = std::string("PR_GET_NO_NEW_PRIVS failed (soft): ") + std::strerror(errno);
    }
    report.items.push_back(Item("no_new_privs", supported || !require_assets, std::move(detail)));
  }

  // Observation of yama. A scope of 0 is reported, not pretended to be a deny.
  // Seccomp ptrace deny lives in plna_sandbox and is not re-proven here.
  {
    int scope = -1;
    std::ifstream in("/proc/sys/kernel/yama/ptrace_scope");
    const bool readable = static_cast<bool>(in >> scope);
    std::string detail;
    if (readable) {
      detail = "yama ptrace_scope=" + std::to_string(scope) + " (observed; not a seccomp proof)";
    } else if (require_assets) {
      detail = "unreadable /proc/sys/kernel/yama/ptrace_scope";
    } else {
      detail = "unreadable yama ptrace_scope (soft)";
    }
    report.items.push_back(Item("ptrace_scope", readable || !require_assets, std::move(detail)));
  }

  report.items.push_back(
      Item("language_policy",
           true,
           "informational: daemons C++20; asm only boot/crypto snippets (ADR-008)"));

  // Honest trust_level: never treat software stub as a passing HW root.
  const auto tpm = ProbeTpm(root);
  const bool tpm_hw = tpm.trust_level == TrustLevel::HwRoot;
  report.items.push_back(Item("tpm",
                              true,
                              std::string("trust_level=") + TrustLevelName(tpm.trust_level) +
                                  " mode=" + std::string(TpmModeName(tpm.mode)) + " — " +
                                  tpm.detail));
  report.items.push_back(Item(
      "tpm_hw_root",
      tpm_hw,
      tpm_hw ? "HW-ROOT seal available"
             : std::string(TrustLevelName(tpm.trust_level)) + " (not a hardware root of trust)"));

  ec.clear();
  const bool attest = fs::is_directory(r / "security" / "attest", ec) && !ec;
  report.items.push_back(Item("attest_dir", attest, attest ? "security/attest ok" : "missing"));

  const int landlock_abi = ProbeLandlockAbi();
  const bool landlock_ok = landlock_abi >= 1;
  {
    std::string detail;
    if (landlock_ok) {
      detail = "landlock ABI " + std::to_string(landlock_abi);
    } else if (require_assets) {
      detail = "landlock syscall unavailable";
    } else {
      detail = "landlock syscall unavailable (soft)";
    }
    report.items.push_back(
        Item("landlock", require_assets ? landlock_ok : true, std::move(detail)));
  }

  const auto stamp = LoadBootStamp(r);
  bool boot_ok = true;
  if (stamp.present && stamp.unreadable && require_assets)
    boot_ok = false;
  if (stamp.present && !stamp.unreadable && stamp.saw_fail && require_assets)
    boot_ok = false;
  if (stamp.present && !stamp.unreadable && !stamp.saw_pass && !stamp.saw_fail && require_assets)
    boot_ok = false;
  report.items.push_back(Item("boot_contract", boot_ok, DescribeStamp(stamp)));

  // ADR-009: mount_policy + RO manifest (scaffold stand-in for dm-verity).
  {
    std::string detail;
    const bool ok = MountPolicyOk(root, require_assets, detail);
    report.items.push_back(Item("mount_policy", ok, std::move(detail)));
  }
  {
    std::string detail;
    const fs::path dig = r / "security" / "attest" / "ro_manifest.sha512";
    const bool present = FileNonEmpty(dig);
    if (require_assets) {
      const bool ok = present && VerifyRoManifest(root, detail);
      if (!present)
        detail = "missing security/attest/ro_manifest.sha512";
      report.items.push_back(Item("ro_manifest", ok, std::move(detail)));
    } else if (present) {
      const bool ok = VerifyRoManifest(root, detail);
      report.items.push_back(Item("ro_manifest", ok, ok ? detail : detail + " (soft present)"));
    } else {
      report.items.push_back(Item("ro_manifest", true, "no ro_manifest yet (scaffold soft)"));
    }
  }

  report.ok = true;
  for (const auto& it : report.items) {
    if (!it.ok) {
      report.ok = false;
      break;
    }
  }
  return report;
}

}  // namespace plna::harden
