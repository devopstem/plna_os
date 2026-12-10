// Network mediation: CLONE_NEWNET removes the IP stack; pathname AF_UNIX
// still connects across that boundary (abstract sockets are netns-local).
// Locked CI user_ns may return EACCES on pathname connect — skip (77).
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "plna/sandbox/namespace.hpp"

#include "test_tmpdir.hpp"

namespace {

constexpr int kSkip = 77;  // CTest SKIP_RETURN_CODE

bool ReadNs(const char* path, std::string& out) {
  char buf[64];
  const ssize_t n = ::readlink(path, buf, sizeof(buf) - 1);
  if (n < 0)
    return false;
  buf[n] = '\0';
  out.assign(buf, static_cast<size_t>(n));
  return true;
}

int ListenUnix(const std::string& path) {
  ::unlink(path.c_str());
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return -1;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 4) != 0) {
    ::close(fd);
    ::unlink(path.c_str());
    return -1;
  }
  return fd;
}

bool ConnectUnix(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return false;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  const int err = errno;
  ::close(fd);
  if (rc == 0)
    return true;
  errno = err;
  return false;
}

bool ConnectInetBlocked(std::uint32_t addr_host) {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return false;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(9);
  addr.sin_addr.s_addr = htonl(addr_host);
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  const int err = errno;
  ::close(fd);
  if (rc == 0 || err == EINPROGRESS || err == ECONNREFUSED)
    return false;
  return err == ENETUNREACH || err == ENETDOWN || err == EHOSTUNREACH || err == EADDRNOTAVAIL;
}

struct Expect {
  bool net_changes = false;
  bool mnt_changes = false;
  bool check_pid_ns = false;
  bool unix_ok = false;
  bool ip_blocked = false;
};

int Child(const plna::sandbox::NamespaceConfig& cfg,
          const Expect& exp,
          const std::string& parent_net,
          const std::string& parent_mnt,
          const std::string& sock_path) {
  std::string err;
  if (!plna::sandbox::EnterNamespaces(cfg, err)) {
    std::fprintf(stderr, "EnterNamespaces: %s\n", err.c_str());
    if (err.find("Operation not permitted") != std::string::npos ||
        err.find("Permission denied") != std::string::npos) {
      return kSkip;
    }
    return 10;
  }
  std::string net;
  std::string mnt;
  if (!ReadNs("/proc/self/ns/net", net) || !ReadNs("/proc/self/ns/mnt", mnt)) {
    std::fprintf(stderr, "readlink ns failed: %s\n", std::strerror(errno));
    return 11;
  }
  if ((net != parent_net) != exp.net_changes) {
    std::fprintf(stderr,
                 "netns parent=%s child=%s (expect change=%d)\n",
                 parent_net.c_str(),
                 net.c_str(),
                 exp.net_changes ? 1 : 0);
    return 12;
  }
  if ((mnt != parent_mnt) != exp.mnt_changes) {
    std::fprintf(stderr,
                 "mnt ns parent=%s child=%s (expect change=%d)\n",
                 parent_mnt.c_str(),
                 mnt.c_str(),
                 exp.mnt_changes ? 1 : 0);
    return 13;
  }
  if (exp.check_pid_ns) {
    const pid_t grand = ::fork();
    if (grand < 0)
      return 14;
    if (grand == 0) {
      _exit(::getpid() == 1 ? 0 : 15);
    }
    int st = 0;
    if (::waitpid(grand, &st, 0) < 0)
      return 16;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
      return 15;
  }
  if (exp.unix_ok && !ConnectUnix(sock_path)) {
    const int err = errno;
    std::fprintf(stderr, "pathname AF_UNIX connect failed: %s\n", std::strerror(err));
    // GitHub-hosted runners often deny pathname connect after user_ns.
    if (err == EACCES || err == EPERM)
      return kSkip;
    return 17;
  }
  if (exp.ip_blocked && (!ConnectInetBlocked(0x7f000001) || !ConnectInetBlocked(0x01010101))) {
    std::fprintf(stderr, "IP stack still usable inside netns\n");
    return 18;
  }
  return 0;
}

int Run(const plna::sandbox::NamespaceConfig& cfg,
        const Expect& exp,
        const std::string& sock_path) {
  std::string parent_net;
  std::string parent_mnt;
  if (!ReadNs("/proc/self/ns/net", parent_net) || !ReadNs("/proc/self/ns/mnt", parent_mnt)) {
    std::fprintf(stderr, "parent readlink ns failed\n");
    return 2;
  }
  const pid_t pid = ::fork();
  if (pid < 0)
    return 2;
  if (pid == 0) {
    _exit(Child(cfg, exp, parent_net, parent_mnt, sock_path));
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0)
    return 2;
  if (!WIFEXITED(st)) {
    std::fprintf(stderr, "child died by signal %d\n", WTERMSIG(st));
    return 3;
  }
  return WEXITSTATUS(st);
}

}  // namespace

int main() {
  std::string err;
  plna::sandbox::NamespaceConfig none{
      .user_ns = false,
      .mount_ns = false,
      .pid_ns = false,
      .net_ns = false,
  };
  if (!plna::sandbox::EnterNamespaces(none, err)) {
    std::cerr << "empty config should succeed: " << err << "\n";
    return 1;
  }

  plna::test::PrivateTmpDir nsdir("plna-ns");
  const std::string sock = (nsdir.path / "ns.sock").string();
  const int lfd = ListenUnix(sock);
  if (lfd < 0) {
    std::perror("listen unix");
    return 1;
  }

  plna::sandbox::NamespaceConfig isolated{
      .user_ns = true,
      .mount_ns = true,
      .pid_ns = true,
      .net_ns = true,
  };
  const int isolated_rc = Run(isolated,
                              Expect{
                                  .net_changes = true,
                                  .mnt_changes = true,
                                  .check_pid_ns = true,
                                  .unix_ok = true,
                                  .ip_blocked = true,
                              },
                              sock);
  if (isolated_rc == kSkip) {
    ::close(lfd);
    ::unlink(sock.c_str());
    std::cout << "SKIP: user/mount/net ns limited in this environment\n";
    return kSkip;
  }
  if (isolated_rc != 0) {
    std::cerr << "isolated namespaces failed rc=" << isolated_rc << "\n";
    ::close(lfd);
    ::unlink(sock.c_str());
    return isolated_rc;
  }

  plna::sandbox::NamespaceConfig host_net{
      .user_ns = true,
      .mount_ns = true,
      .pid_ns = true,
      .net_ns = false,
  };
  const int host_rc = Run(host_net,
                          Expect{
                              .net_changes = false,
                              .mnt_changes = true,
                              .check_pid_ns = true,
                              .unix_ok = true,
                              .ip_blocked = false,
                          },
                          sock);
  ::close(lfd);
  ::unlink(sock.c_str());
  if (host_rc == kSkip) {
    std::cout << "SKIP: user/mount ns limited in this environment\n";
    return kSkip;
  }
  if (host_rc != 0) {
    std::cerr << "net_ns=false failed rc=" << host_rc << "\n";
    return host_rc;
  }

  std::cout << "test_namespace OK\n";
  return 0;
}
