#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/harden/policy.hpp"
#include "plna/harden/selfcheck.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/manifest/manifest.hpp"
#include "plna/sandbox/landlock.hpp"
#include "plna/sandbox/mount.hpp"
#include "plna/sandbox/spawn.hpp"

namespace fs = std::filesystem;

namespace {

bool DemoExact() {
  const char* demo = std::getenv("PLNA_DEMO");
  return demo && demo[0] == '1' && demo[1] == '\0';
}

// Field image: device_mode stamp, --require-boot-ok, or PLNA_REQUIRE_BOOT_OK=1.
bool FieldImage(const fs::path& root, bool require_boot_ok_flag) {
  if (require_boot_ok_flag)
    return true;
  const char* env = std::getenv("PLNA_REQUIRE_BOOT_OK");
  if (env != nullptr && std::string(env) == "1")
    return true;
  std::error_code ec;
  return fs::is_regular_file(root / "data" / "system" / "device_mode", ec) && !ec;
}

// All sandbox disable flags need PLNA_DEMO=1. Field images refuse them even then.
bool AllowSandboxDisable(const char* flag, bool field) {
  if (field) {
    std::cerr << "plna-spawn: DENIED " << flag << " (field image)\n";
    return false;
  }
  if (!DemoExact()) {
    std::cerr << "plna-spawn: DENIED " << flag << " (requires PLNA_DEMO=1)\n";
    return false;
  }
  return true;
}

void Usage() {
  std::cerr << "plna-spawn — launch .plna app under namespaces+Landlock+seccomp\n"
            << "  plna-spawn --root <sysroot> --package <id>\n"
            << "             [--no-landlock] [--no-seccomp] [--no-namespaces] "
               "[--no-pid-ns] [--no-net-ns]\n"
            << "             [--squashfuse <bin>] [--token <tok>] [--secret <s>]\n"
            << "             [--require-boot-ok] [--] [cmd args...]\n"
            << "  plna-spawn --check-landlock\n"
            << "  Boot gate (device_mode, --require-boot-ok, or "
               "PLNA_REQUIRE_BOOT_OK=1):\n"
            << "    refuse launch unless run/plna-init.boot contains "
               "selfcheck=pass.\n"
            << "    Field images: Landlock/seccomp/namespaces mandatory — "
               "--no-* and PLNA_DEMO continue are DENIED.\n"
            << "\n"
            << "Without --token, mints PLNA_CAP_TOKEN from installed\n"
            << "manifest.permissions. OEM-restricted perms are dropped, except\n"
            << "STORE_WRITE on com.plna.hub.dashboard.\n"
            << "Bare launch execs manifest.entry with --root <sysroot>.\n"
            << "A -- argv whose first word is an executable replaces the entry\n"
            << "(demo override; requires PLNA_ALLOW_SPAWN_OVERRIDE for scaffold "
               "demos; DENIED on field images).\n"
            << "Network namespace is on by default (empty IP stack; pathname\n"
            << "AF_UNIX under run/plna-app-ipc still reaches ipcd). --no-net-ns\n"
            << "requires PLNA_DEMO=1 (debug only).\n";
}

std::string ReadText(const fs::path& p) {
  std::ifstream in(p);
  if (!in)
    throw std::runtime_error("cannot read " + p.string());
  return {std::istreambuf_iterator<char>(in), {}};
}

std::string FindSquashfuse(const std::string& explicit_bin) {
  if (!explicit_bin.empty() && fs::exists(explicit_bin))
    return explicit_bin;
#ifdef PLNA_SQUASHFUSE_BIN
  if (fs::exists(PLNA_SQUASHFUSE_BIN))
    return PLNA_SQUASHFUSE_BIN;
#endif
  for (const char* c : {"third_party/host-sdk/bin/squashfuse", "/usr/bin/squashfuse"}) {
    if (fs::exists(c))
      return c;
  }
  return {};
}

bool IsOverrideCommand(const std::vector<std::string>& cmd) {
  if (cmd.empty())
    return false;
  return ::access(cmd.front().c_str(), X_OK) == 0;
}

bool HasFlag(const std::vector<std::string>& args, const std::string& flag) {
  for (const auto& a : args) {
    if (a == flag)
      return true;
  }
  return false;
}

std::string ResolveEntry(const fs::path& package_root, const std::string& entry) {
  if (entry.empty()) {
    throw std::runtime_error("manifest missing entry");
  }
  if (entry.front() == '/') {
    return (package_root / entry.substr(1)).string();
  }
  return (package_root / entry).string();
}

// Host scaffold does not block. Device images and explicit flags do.
bool RequireBootOk(const fs::path& root, bool flag) {
  return FieldImage(root, flag);
}

std::string MintFromManifest(const std::string& package,
                             const plna::manifest::Manifest& manifest,
                             const std::string& secret) {
  std::vector<std::string> perms;
  int dropped_oem = 0;
  for (const auto& p : manifest.permissions) {
    if (plna::harden::IsOemRestrictedPermission(p) &&
        !plna::harden::OemPermAllowedForPackage(package, p)) {
      ++dropped_oem;
      continue;
    }
    perms.push_back(p);
  }
  if (perms.empty()) {
    if (dropped_oem > 0) {
      std::cerr << "plna-spawn: all manifest.permissions are OEM-restricted; "
                   "no PLNA_CAP_TOKEN\n";
    }
    return {};
  }
  const auto now = static_cast<std::uint64_t>(std::time(nullptr));
  plna::ipc::CapabilityToken claims{
      .id = "spawn-" + package + "-" + std::to_string(now),
      .package = package,
      .permissions = perms,
      .expires_unix = now + 3600,
      .audience = "plna.service.*",
  };
  std::cout << "plna-spawn: minted PLNA_CAP_TOKEN from manifest.permissions (" << perms.size()
            << ")\n";
  return plna::ipc::MintToken(claims, secret);
}

}  // namespace

int main(int argc, char** argv) {
  fs::path root = "sysroot";
  std::string package;
  bool landlock = true;
  bool seccomp = true;
  bool namespaces = true;
  bool pid_ns = true;
  bool net_ns = true;
  std::string squashfuse_bin;
  std::string token;
  std::string secret = plna::ipc::DefaultIpcSecret();
  bool require_boot_ok = false;
  std::vector<std::string> cmd;

  // First pass: collect --root / field triggers so --no-* can be field-denied.
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc)
      root = argv[++i];
    else if (a == "--require-boot-ok")
      require_boot_ok = true;
    else if (a == "--")
      break;
  }
  try {
    root = fs::absolute(root);
  } catch (...) {
    std::cerr << "plna-spawn: DENIED bad --root\n";
    return 2;
  }
  const bool field = FieldImage(root, require_boot_ok);

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc) {
      ++i;
      continue;
    }
    if (a == "--package" && i + 1 < argc)
      package = argv[++i];
    else if (a == "--no-landlock") {
      if (!AllowSandboxDisable("--no-landlock", field))
        return 2;
      landlock = false;
    } else if (a == "--no-seccomp") {
      if (!AllowSandboxDisable("--no-seccomp", field))
        return 2;
      seccomp = false;
    } else if (a == "--no-namespaces") {
      if (!AllowSandboxDisable("--no-namespaces", field))
        return 2;
      namespaces = false;
    } else if (a == "--no-pid-ns") {
      if (!AllowSandboxDisable("--no-pid-ns", field))
        return 2;
      pid_ns = false;
    } else if (a == "--no-net-ns") {
      if (!AllowSandboxDisable("--no-net-ns", field))
        return 2;
      net_ns = false;
    } else if (a == "--squashfuse" && i + 1 < argc)
      squashfuse_bin = argv[++i];
    else if (a == "--token" && i + 1 < argc)
      token = argv[++i];
    else if (a == "--secret" && i + 1 < argc)
      secret = argv[++i];
    else if (a == "--require-boot-ok") {
      /* already recorded */
    } else if (a == "--check-landlock") {
      std::cout << (plna::sandbox::LandlockSupported() ? "landlock: yes\n" : "landlock: no\n");
      return plna::sandbox::LandlockSupported() ? 0 : 1;
    } else if (a == "--") {
      for (int j = i + 1; j < argc; ++j)
        cmd.emplace_back(argv[j]);
      break;
    } else if (a == "--help") {
      Usage();
      return 0;
    } else {
      cmd.emplace_back(a);
    }
  }

  if (package.empty()) {
    Usage();
    return 2;
  }

  // Field: force full sandbox — ignore any earlier disable that slipped through.
  if (field) {
    landlock = true;
    seccomp = true;
    namespaces = true;
    pid_ns = true;
    net_ns = true;
  }

  try {
    if (RequireBootOk(root, require_boot_ok)) {
      std::string why;
      if (!plna::harden::BootSelfCheckPassed(root.string(), why)) {
        std::cerr << "plna-spawn: refusing launch until selfcheck=pass (" << why << ")\n";
        return 1;
      }
      std::cout << "plna-spawn: boot gate selfcheck=pass\n";
    }
    const auto manifest_path = root / "data" / "system" / "packages" / (package + ".json");
    auto m = plna::manifest::Parse(ReadText(manifest_path));

    const auto image = root / "data" / "app-images" / (package + ".sqfs");
    const auto fuse_mnt = root / "apps" / package / "mnt";
    auto package_root = root / "apps" / package / "rootfs";

    // Prefer live FUSE mount of squashfs when possible.
    squashfuse_bin = FindSquashfuse(squashfuse_bin);
    bool used_fuse = false;
    if (!squashfuse_bin.empty() && fs::exists(image)) {
      std::string err;
      // Clean previous mount if any.
      plna::sandbox::UnmountFuse(fuse_mnt.string(), err);
      fs::create_directories(fuse_mnt);
      if (plna::sandbox::MountSquashfuse(image.string(), fuse_mnt.string(), squashfuse_bin, err)) {
        package_root = fuse_mnt;
        used_fuse = true;
        std::cout << "plna-spawn: squashfuse " << image << " -> " << fuse_mnt << "\n";
      } else {
        std::cerr << "plna-spawn: squashfuse skipped: " << err << "\n";
      }
    }

    if (!fs::exists(package_root)) {
      std::cerr << "missing package rootfs/mount: " << package_root << "\n";
      return 1;
    }

    plna::sandbox::SpawnRequest req;
    req.root = root.string();
    req.package_root = package_root.string();
    req.data_dir = (root / "data" / "apps" / package).string();
    req.manifest = std::move(m);
    req.enable_landlock = landlock;
    req.enable_seccomp = seccomp;
    req.enable_namespaces = namespaces;
    req.enable_pid_ns = pid_ns;
    req.enable_net_ns = net_ns;
    req.field_image = field;

    const char* ov = std::getenv("PLNA_ALLOW_SPAWN_OVERRIDE");
    const bool allow_override = !field && ov && ov[0] == '1' && ov[1] == '\0';
    if (IsOverrideCommand(cmd) && field) {
      std::cerr << "plna-spawn: DENIED host exec override (field image)\n";
      return 2;
    }
    if (IsOverrideCommand(cmd) && allow_override) {
      req.argv = cmd;
    } else if (IsOverrideCommand(cmd) && !allow_override) {
      // Demo used to exec host binaries with a package token — gated now.
      std::cerr << "plna-spawn: refusing host exec override "
                   "(set PLNA_ALLOW_SPAWN_OVERRIDE to 1 for scaffold demos)\n";
      return 2;
    } else {
      std::vector<std::string> args;
      args.push_back(ResolveEntry(package_root, req.manifest.entry));
      args.insert(args.end(), cmd.begin(), cmd.end());
      if (!HasFlag(args, "--root")) {
        args.push_back("--root");
        args.push_back(root.string());
      }
      req.argv = std::move(args);
    }

    // Mint capability from installed manifest.permissions unless --token.
    if (token.empty()) {
      token = MintFromManifest(package, req.manifest, secret);
    } else {
      plna::ipc::CapabilityToken claims;
      if (!plna::ipc::VerifyToken(token, secret, claims)) {
        std::cerr << "plna-spawn: --token invalid or expired\n";
        return 1;
      }
      if (claims.package != package) {
        std::cerr << "plna-spawn: --token package mismatch (token=" << claims.package
                  << " spawn=" << package << ")\n";
        return 1;
      }
      // Token perms must be ⊆ manifest (no privilege escalation via --token).
      for (const auto& p : claims.permissions) {
        bool allowed = false;
        for (const auto& m : req.manifest.permissions) {
          if (m == p) {
            allowed = true;
            break;
          }
        }
        if (!allowed) {
          std::cerr << "plna-spawn: --token has undeclared perm " << p << "\n";
          return 1;
        }
        if (plna::harden::IsOemRestrictedPermission(p) &&
            !plna::harden::OemPermAllowedForPackage(package, p)) {
          std::cerr << "plna-spawn: --token OEM perm refused: " << p << "\n";
          return 1;
        }
      }
    }

    req.env = {
        "PLNA_PACKAGE=" + package,
        "PLNA_SYSROOT=" + root.string(),
        std::string("PLNA_MOUNT=") + (used_fuse ? "squashfuse" : "rootfs"),
        "PLNA_SDK_VERSION=1.0.0",
    };
    if (!token.empty()) {
      req.env.push_back("PLNA_CAP_TOKEN=" + token);
    }

    fs::create_directories(req.data_dir);

    std::string error;
    auto result = plna::sandbox::SpawnSandboxed(req, true, error);
    if (!error.empty()) {
      std::cerr << "spawn error: " << error << "\n";
      return 1;
    }
    if (WIFEXITED(result.status))
      return WEXITSTATUS(result.status);
    if (WIFSIGNALED(result.status))
      return 128 + WTERMSIG(result.status);
    return 1;
  } catch (const std::exception& ex) {
    std::cerr << "plna-spawn: " << ex.what() << "\n";
    return 1;
  }
}
