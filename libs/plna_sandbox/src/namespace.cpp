#include "plna/sandbox/namespace.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sched.h>
#include <sys/types.h>
#include <unistd.h>

namespace plna::sandbox {
namespace {

bool WriteFile(const char* path, const std::string& data) {
  std::ofstream out(path);
  if (!out)
    return false;
  out << data;
  return static_cast<bool>(out);
}

bool MapIds() {
  // Deny setgroups then map uid/gid 0 inside -> current outside.
  const uid_t uid = ::getuid();
  const gid_t gid = ::getgid();
  WriteFile("/proc/self/setgroups", "deny");
  if (!WriteFile("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1\n")) {
    return false;
  }
  if (!WriteFile("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1\n")) {
    return false;
  }
  return true;
}

}  // namespace

bool EnterNamespaces(const NamespaceConfig& cfg, std::string& error) {
  int flags = 0;
  // One unshare() call. When CLONE_NEWUSER is combined with other CLONE_NEW*
  // flags, the kernel creates the user namespace first and the caller holds
  // CAP_NET_ADMIN inside it, so CLONE_NEWNET works for an unprivileged parent.
  // A later, separate unshare(CLONE_NEWNET) would fail closed without that cap.
  if (cfg.user_ns)
    flags |= CLONE_NEWUSER;
  if (cfg.mount_ns)
    flags |= CLONE_NEWNS;
  if (cfg.pid_ns)
    flags |= CLONE_NEWPID;
  if (cfg.net_ns)
    flags |= CLONE_NEWNET;

  if (flags == 0)
    return true;

  if (::unshare(flags) != 0) {
    error = std::string("unshare: ") + std::strerror(errno);
    return false;
  }
  if (cfg.user_ns && !MapIds()) {
    error = "failed to write uid/gid map";
    return false;
  }
  return true;
}

}  // namespace plna::sandbox
