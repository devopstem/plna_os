#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "plna/ipc/socket_util.hpp"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <limits.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"

namespace plna::ipc {
namespace {

namespace fs = std::filesystem;

std::string ReadExe(pid_t pid) {
  if (pid <= 0)
    return {};
  char buf[PATH_MAX];
  const std::string link = "/proc/" + std::to_string(pid) + "/exe";
  const ssize_t n = ::readlink(link.c_str(), buf, sizeof(buf) - 1);
  if (n <= 0)
    return {};
  buf[n] = '\0';
  std::string exe(buf, static_cast<size_t>(n));
  if (exe.find(" (deleted)") != std::string::npos)
    return {};
  if (exe.empty() || exe[0] != '/')
    return {};
  return exe;
}

// Exact match against allowlisted absolute paths (canonical). Basename alone
// is not enough — a same-UID copy named "ipcd" must not pass.
bool ExeIsAllowlisted(const std::string& exe, const char* want_base, const char* env_override) {
  if (exe.empty() || !want_base)
    return false;
  std::error_code ec;
  const fs::path canon = fs::weakly_canonical(exe, ec);
  if (ec)
    return false;
  if (canon.filename() != want_base)
    return false;

  std::vector<fs::path> allowed;
  if (env_override) {
    if (const char* e = std::getenv(env_override)) {
      if (*e)
        allowed.emplace_back(e);
    }
  }
  if (const char* root = std::getenv("PLNA_ROOT")) {
    allowed.push_back(fs::path(root) / "bin" / want_base);
    allowed.push_back(fs::path(root) / "system" / want_base / want_base);
  }
  char self[PATH_MAX];
  const ssize_t n = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
  if (n > 0) {
    self[n] = '\0';
    const fs::path me(self);
    // build tree: .../system/netd/netd → .../system/<want>/<want>
    allowed.push_back(me.parent_path().parent_path() / want_base / want_base);
    // installed siblings: .../bin/netd → .../bin/<want>
    allowed.push_back(me.parent_path() / want_base);
  }

  for (const auto& cand : allowed) {
    if (cand.empty() || cand.string()[0] != '/')
      continue;
    if (cand.string().find("..") != std::string::npos)
      continue;
    const fs::path ac = fs::weakly_canonical(cand, ec);
    if (ec)
      continue;
    if (ac == canon)
      return true;
  }
  return false;
}

bool PeerTrusted(pid_t pid, uid_t peer_uid) {
  // Brokers are same-UID host scaffold; cross-UID is always deny.
  if (peer_uid != ::getuid())
    return false;
  const std::string exe = ReadExe(pid);
  if (exe.empty())
    return false;
  if (ExeIsAllowlisted(exe, "ipcd", "PLNA_IPCD_BIN"))
    return true;
  // System shell OOBE dials netd/camerad directly (gateway MAC still required).
  if (ExeIsAllowlisted(exe, "plna-shell", "PLNA_SHELL_BIN"))
    return true;
  return false;
}

}  // namespace

int ListenUnix(std::string_view path) {
  fs::path p{std::string(path)};
  fs::create_directories(p.parent_path());
  std::error_code ec;
  fs::remove(p, ec);

  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return -1;
  }
  std::memcpy(addr.sun_path, path.data(), path.size());
  addr.sun_path[path.size()] = '\0';

  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  if (::fchmod(fd, 0600) != 0) {
    ::chmod(p.c_str(), 0600);
  }
  if (::listen(fd, 16) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

int ConnectUnix(std::string_view path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return -1;
  }
  std::memcpy(addr.sun_path, path.data(), path.size());
  addr.sun_path[path.size()] = '\0';

  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

void CloseFd(int fd) {
  if (fd >= 0)
    ::close(fd);
}

bool AcceptBrokerPeer(int client_fd) {
  if (client_fd < 0)
    return false;
  // Demo/CI only — never default-on in production paths.
  if (const char* e = std::getenv("PLNA_ALLOW_BROKER_DIRECT")) {
    if (e[0] == '1' && e[1] == '\0')
      return true;
  }
  ucred cred{};
  socklen_t len = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
    return false;
  }
  return PeerTrusted(cred.pid, cred.uid);
}

bool AuthorizeBrokerClient(int client_fd, const BackendRequest& req, Response* resp) {
  if (!resp)
    return false;
  if (!AcceptBrokerPeer(client_fd)) {
    resp->ok = false;
    resp->error = "DENIED: peer not ipcd";
    return false;
  }
  const std::string secret = DefaultIpcSecret();
  if (!VerifyBackendGateway(req.id, req.package, req.method, req.gateway, secret)) {
    resp->ok = false;
    resp->id = req.id;
    resp->error = "DENIED: backend gateway (call via ipcd)";
    return false;
  }
  return true;
}

int RefuseScaffoldIpcSecret(const char* broker_name) {
  const char* name = (broker_name && *broker_name) ? broker_name : "broker";
  const std::string secret = DefaultIpcSecret();
  if (!ScaffoldIpcSecretAllowed(secret)) {
    std::cerr << name
              << ": DENIED default plna-dev-secret "
                 "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
    return 2;
  }
  return 0;
}

void DrainAuthorizedBroker(int listen_fd,
                           volatile std::sig_atomic_t* stop,
                           const AuthorizedBrokerHandler& handler) {
  if (listen_fd < 0 || !stop || !handler)
    return;
  while (!*stop) {
    const int cfd = ::accept(listen_fd, nullptr, nullptr);
    if (cfd < 0) {
      if (*stop)
        break;
      continue;
    }
    std::string raw;
    Response resp;
    if (!ReadFrame(cfd, raw)) {
      CloseFd(cfd);
      continue;
    }
    try {
      auto req = ParseBackendRequest(raw);
      if (!AuthorizeBrokerClient(cfd, req, &resp)) {
        // deny already in resp
      } else {
        resp = handler(req);
      }
    } catch (const std::exception& ex) {
      resp.ok = false;
      resp.error = ex.what();
    }
    WriteFrame(cfd, SerializeResponse(resp));
    CloseFd(cfd);
  }
}

}  // namespace plna::ipc
