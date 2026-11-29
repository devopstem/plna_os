#pragma once

#include <string>

namespace plna::sandbox {

struct NamespaceConfig {
  bool user_ns = true;
  bool mount_ns = true;
  bool pid_ns = true;
};

// Enter user+mount(+pid) namespaces. Call in child before mounts/sandbox.
// Returns false on failure (error filled).
bool EnterNamespaces(const NamespaceConfig& cfg, std::string& error);

}  // namespace plna::sandbox
