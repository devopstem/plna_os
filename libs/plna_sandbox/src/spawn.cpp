#include "plna/sandbox/spawn.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <vector>

#include "plna/sandbox/landlock.hpp"
#include "plna/sandbox/mount.hpp"
#include "plna/sandbox/namespace.hpp"
#include "plna/sandbox/seccomp.hpp"

namespace plna::sandbox {
namespace fs = std::filesystem;

std::vector<PathRule> RulesFromManifest(const SpawnRequest& req) {
  std::vector<PathRule> rules;
  rules.push_back({req.package_root, "ro"});
  rules.push_back({req.data_dir, "rw"});
  // Apps may talk ONLY to the app-facing ipcd dir — broker socks live under
  // run/plna-ipc/ and are intentionally not in the Landlock allow-list.
  // ipc: AF_UNIX connect to ipcd + nested Wayland under plna-app-ipc.
  rules.push_back({req.root + "/run/plna-app-ipc", "ipc"});
  rules.push_back({req.root + "/plna/themes", "ro"});
  rules.push_back({req.root + "/system/lib", "ro"});
  rules.push_back({"/lib", "ro"});
  rules.push_back({"/lib64", "ro"});
  rules.push_back({"/usr/lib", "ro"});
  rules.push_back({"/usr/lib64", "ro"});
  rules.push_back({"/usr/bin", "ro"});
  rules.push_back({"/bin", "ro"});
  rules.push_back({"/etc", "ro"});
  rules.push_back({"/dev/null", "rw"});
  rules.push_back({"/dev/urandom", "ro"});
  rules.push_back({"/tmp", "rw"});

  const fs::path root_abs = fs::weakly_canonical(req.root);
  auto under_prefix = [](const std::string& path, std::string prefix) {
    if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
    return path == prefix.substr(0, prefix.size() - 1) ||
           path.rfind(prefix, 0) == 0;
  };
  const fs::path broker_ipc = root_abs / "run" / "plna-ipc";
  // ADR-009 platform cells — never grant via package filesystem_rules.
  const fs::path banned[] = {
      root_abs / "run" / "plna-ipc",
      root_abs / "data" / "system",
      root_abs / "data" / "hub" / "keys",
      root_abs / "data" / "hub-store",
  };
  for (const auto& r : req.manifest.filesystem_rules) {
    if (r.access == "none") continue;
    std::string path = r.path;
    if (path.empty()) continue;
    if (path.find("..") != std::string::npos) {
      std::cerr << "plna-spawn: rejecting filesystem_rules path with ..: "
                << path << "\n";
      continue;
    }
    fs::path candidate;
    if (path[0] == '/') {
      candidate = fs::path(req.root) / path.substr(1);
    } else {
      candidate = fs::path(req.root) / path;
    }
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(candidate, ec);
    if (ec) continue;
    const auto root_s = root_abs.string();
    const auto can_s = canon.string();
    // Path-boundary: reject /sysroot-evil when root is /sysroot.
    if (!under_prefix(can_s, root_s)) {
      std::cerr << "plna-spawn: rejecting path outside sysroot: " << can_s
                << "\n";
      continue;
    }
    bool denied = false;
    for (const auto& ban : banned) {
      if (under_prefix(can_s, ban.string())) {
        std::cerr << "plna-spawn: DENIED filesystem_rules under platform cell "
                  << ban.filename().string() << ": " << can_s << "\n";
        denied = true;
        break;
      }
    }
    // Also catch run/plna-ipc via broker_ipc (same as banned[0]; keep message).
    if (!denied && under_prefix(can_s, broker_ipc.string())) {
      std::cerr << "plna-spawn: DENIED filesystem_rules under run/plna-ipc: "
                << can_s << "\n";
      denied = true;
    }
    if (denied) continue;
    rules.push_back({can_s, r.access});
  }
  return rules;
}

SpawnResult SpawnSandboxed(const SpawnRequest& req, bool wait, std::string& error) {
  SpawnResult out;
  const pid_t pid = ::fork();
  if (pid < 0) {
    error = "fork failed";
    return out;
  }
  if (pid == 0) {
    std::string err;

    if (req.enable_namespaces) {
      // net_ns drops the IP stack. Mediated networking is filesystem AF_UNIX
      // to <sysroot>/run/plna-app-ipc (ipcd); pathname sockets survive netns.
      NamespaceConfig ns{
          .user_ns = true,
          .mount_ns = true,
          .pid_ns = req.enable_pid_ns,
          .net_ns = req.enable_net_ns,
      };
      if (!EnterNamespaces(ns, err)) {
        std::cerr << "plna-spawn namespace: " << err << "\n";
        _exit(124);
      }
      // If PID ns entered, we are PID 1 — fork the real app.
      if (req.enable_pid_ns) {
        const pid_t app = ::fork();
        if (app < 0) _exit(124);
        if (app > 0) {
          int st = 0;
          ::waitpid(app, &st, 0);
          _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
        }
      }
      // ADR-009: package RO; data cell noexec; soft RO for system/plna.
      if (!SetupAppMounts(req.root, req.package_root, req.data_dir, err)) {
        std::cerr << "plna-spawn mounts: " << err << "\n";
        _exit(124);
      }
    }

    if (req.enable_landlock) {
      auto rules = RulesFromManifest(req);
      if (!ApplyLandlock(rules, err)) {
        std::cerr << "plna-spawn landlock: " << err << "\n";
        // Fail closed when the kernel has Landlock.
        if (LandlockSupported()) _exit(125);
        // Field images: Landlock mandatory — no PLNA_DEMO continue.
        if (req.field_image) {
          std::cerr << "plna-spawn: DENIED Landlock unavailable "
                       "(field image)\n";
          _exit(125);
        }
        // Scaffold hosts without Landlock may continue only under PLNA_DEMO=1.
        const char* demo = std::getenv("PLNA_DEMO");
        if (!demo || demo[0] != '1' || demo[1] != '\0') {
          std::cerr << "plna-spawn: DENIED Landlock unavailable "
                       "(set PLNA_DEMO=1 for scaffold hosts)\n";
          _exit(125);
        }
      }
    }
    if (req.enable_seccomp) {
      const auto profile = req.manifest.seccomp_profile.empty()
                               ? "PLNA_STRICT"
                               : req.manifest.seccomp_profile;
      if (!ApplySeccompProfile(profile, err)) {
        std::cerr << "plna-spawn seccomp: " << err << "\n";
        _exit(126);
      }
    }

    std::vector<std::string> args = req.argv;
    if (args.empty()) {
      std::string entry = req.manifest.entry;
      if (!entry.empty() && entry[0] == '/') {
        entry = (fs::path(req.package_root) / entry.substr(1)).string();
      } else {
        entry = (fs::path(req.package_root) / entry).string();
      }
      args.push_back(entry);
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);

    for (const auto& e : req.env) {
      const auto eq = e.find('=');
      if (eq == std::string::npos) continue;
      ::setenv(e.substr(0, eq).c_str(), e.substr(eq + 1).c_str(), 1);
    }

    // Apps must never inherit host IPC/demo secrets. plna-spawn parent keeps
    // them for MintToken; the child drops them before exec.
    ::unsetenv("PLNA_IPC_SECRET");
    ::unsetenv("PLNA_DEMO");
    ::unsetenv("PLNA_ALLOW_SPAWN_OVERRIDE");
    ::unsetenv("PLNA_ALLOW_BROKER_DIRECT");
    ::unsetenv("PLNA_ALLOW_EMPTY_HUB_SEED");
    ::unsetenv("PLNA_OOBE_ALLOW_WIFI_STUB");
    ::unsetenv("PLNA_ALLOW_RAW");

    ::execv(argv[0], argv.data());
    std::cerr << "plna-spawn exec failed: " << argv[0] << "\n";
    _exit(127);
  }

  out.pid = static_cast<int>(pid);
  if (!wait) return out;
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0) {
    error = "waitpid failed";
    return out;
  }
  out.status = status;
  return out;
}

}
