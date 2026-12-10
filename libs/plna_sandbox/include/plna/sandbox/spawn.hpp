#pragma once

#include <string>
#include <vector>

#include "plna/manifest/manifest.hpp"
#include "plna/sandbox/landlock.hpp"

namespace plna::sandbox {

struct SpawnRequest {
  std::string root;          // sysroot
  std::string package_root;  // extracted app rootfs
  std::string data_dir;      // /data/apps/<pkg>
  plna::manifest::Manifest manifest;
  std::vector<std::string> argv;  // if empty, use manifest.entry
  std::vector<std::string> env;   // KEY=VAL extras
  bool enable_landlock = true;
  bool enable_seccomp = true;
  bool enable_namespaces = true;
  bool enable_pid_ns = true;
  // On when namespaces are on. Private netns; IPC stays pathname AF_UNIX
  // at <sysroot>/run/plna-app-ipc (not isolated by CLONE_NEWNET).
  bool enable_net_ns = true;
  // Field / device image: Landlock missing → always DENIED (no PLNA_DEMO escape).
  bool field_image = false;
};

struct SpawnResult {
  int pid = -1;
  int status = 0;  // waitpid status if wait=true
};

// Fork, apply sandbox in child, exec. If wait=true, waits for exit.
SpawnResult SpawnSandboxed(const SpawnRequest& req, bool wait, std::string& error);

std::vector<PathRule> RulesFromManifest(const SpawnRequest& req);

}  // namespace plna::sandbox
