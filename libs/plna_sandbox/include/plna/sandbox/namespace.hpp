#pragma once

#include <string>

namespace plna::sandbox {

struct NamespaceConfig {
  bool user_ns = true;
  bool mount_ns = true;
  bool pid_ns = true;
  // Empty netns: loopback stays down and there is no route. Apps still reach
  // ipcd through pathname AF_UNIX under run/plna-app-ipc — those sockets are
  // filesystem objects, not netns-scoped (abstract AF_UNIX would be). That is
  // the network mediation path: no raw IP stack, brokers only via the socket
  // the Landlock profile already allows. user_ns is created in the same
  // unshare() so CLONE_NEWNET does not need host CAP_NET_ADMIN.
  bool net_ns = true;
};

// Enter user+mount(+pid)+net namespaces. Call in child before mounts/sandbox.
// Returns false on failure (error filled). All requested flags share one unshare().
bool EnterNamespaces(const NamespaceConfig& cfg, std::string& error);

}  // namespace plna::sandbox
