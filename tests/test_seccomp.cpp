#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "plna/sandbox/seccomp.hpp"

namespace {

// Seccomp is installed only in forked children. The parent (and ctest)
// must stay unrestricted.

int Install(const char* profile) {
  std::string err;
  if (!plna::sandbox::ApplySeccompProfile(profile, err)) {
    std::cerr << "ApplySeccompProfile(" << profile << "): " << err << std::endl;
    return 10;
  }
  return 0;
}

int ChildUnix() {
  if (const int rc = Install("strict"))
    return rc;
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    std::cerr << "AF_UNIX socket: " << std::strerror(errno) << std::endl;
    return 11;
  }
  int sv[2] = {-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    std::cerr << "AF_UNIX socketpair: " << std::strerror(errno) << std::endl;
    ::close(fd);
    return 12;
  }
  const char b = 'p';
  if (::write(sv[0], &b, 1) != 1) {
    std::cerr << "AF_UNIX write: " << std::strerror(errno) << std::endl;
    return 13;
  }
  char got = 0;
  if (::read(sv[1], &got, 1) != 1 || got != b) {
    std::cerr << "AF_UNIX read failed" << std::endl;
    return 14;
  }
  ::close(sv[0]);
  ::close(sv[1]);
  ::close(fd);
  return 0;
}

int ChildInet() {
  if (const int rc = Install("PLNA_STRICT"))
    return rc;
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd >= 0)
    ::close(fd);
  return 11;
}

int ChildInet6() {
  if (const int rc = Install("PLNA_STRICT"))
    return rc;
  const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (fd >= 0)
    ::close(fd);
  return 11;
}

int ChildSocketpairInet() {
  if (const int rc = Install("strict"))
    return rc;
  int sv[2] = {-1, -1};
  if (::socketpair(AF_INET, SOCK_STREAM, 0, sv) == 0) {
    ::close(sv[0]);
    ::close(sv[1]);
  }
  return 11;
}

int ChildNetlink() {
  if (const int rc = Install("PLNA_STRICT"))
    return rc;
  const int fd = ::socket(AF_NETLINK, SOCK_RAW, 0);
  if (fd >= 0)
    ::close(fd);
  return 11;
}

int ChildPacket() {
  if (const int rc = Install("PLNA_STRICT"))
    return rc;
  const int fd = ::socket(AF_PACKET, SOCK_RAW, 0);
  if (fd >= 0)
    ::close(fd);
  return 11;
}

pid_t Spawn(int (*fn)()) {
  const pid_t pid = ::fork();
  if (pid == 0)
    _exit(fn());
  return pid;
}

bool ExpectExit(pid_t pid, int code, const char* what) {
  int st = 0;
  pid_t w = -1;
  do {
    w = ::waitpid(pid, &st, 0);
  } while (w < 0 && errno == EINTR);
  if (w == pid && WIFEXITED(st) && WEXITSTATUS(st) == code)
    return true;
  std::cerr << what << ": ";
  if (w < 0) {
    std::cerr << "waitpid: " << std::strerror(errno);
  } else if (WIFEXITED(st)) {
    std::cerr << "exit " << WEXITSTATUS(st);
  } else if (WIFSIGNALED(st)) {
    std::cerr << "signal " << WTERMSIG(st);
  } else {
    std::cerr << "status " << st;
  }
  std::cerr << std::endl;
  return false;
}

bool ExpectSignal(pid_t pid, int sig, const char* what) {
  int st = 0;
  pid_t w = -1;
  do {
    w = ::waitpid(pid, &st, 0);
  } while (w < 0 && errno == EINTR);
  if (w == pid && WIFSIGNALED(st) && WTERMSIG(st) == sig)
    return true;
  std::cerr << what << ": ";
  if (w < 0) {
    std::cerr << "waitpid: " << std::strerror(errno);
  } else if (WIFEXITED(st)) {
    std::cerr << "exit " << WEXITSTATUS(st);
  } else if (WIFSIGNALED(st)) {
    std::cerr << "signal " << WTERMSIG(st);
  } else {
    std::cerr << "status " << st;
  }
  std::cerr << std::endl;
  return false;
}

}  // namespace

int main() {
  std::string err = "sentinel";
  if (plna::sandbox::ApplySeccompProfile("no-such-profile", err)) {
    std::cerr << "unknown profile was accepted\n";
    return 1;
  }
  if (err != "unknown seccomp profile") {
    std::cerr << "unexpected error: " << err << "\n";
    return 1;
  }
  err = "sentinel";
  if (plna::sandbox::ApplySeccompProfile("", err) || err != "unknown seccomp profile") {
    std::cerr << "empty profile was accepted (" << err << ")\n";
    return 1;
  }

  // Parent must still be able to open IP sockets: the unknown-profile
  // path returns before PR_SET_SECCOMP.
  const int parent_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (parent_fd < 0) {
    std::cerr << "parent AF_INET socket: " << std::strerror(errno) << std::endl;
    return 1;
  }
  ::close(parent_fd);

  const pid_t unix_pid = Spawn(ChildUnix);
  if (unix_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectExit(unix_pid, 0, "AF_UNIX under strict"))
    return 1;

  const pid_t inet_pid = Spawn(ChildInet);
  if (inet_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectSignal(inet_pid, SIGSYS, "socket(AF_INET)"))
    return 1;

  const pid_t inet6_pid = Spawn(ChildInet6);
  if (inet6_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectSignal(inet6_pid, SIGSYS, "socket(AF_INET6)"))
    return 1;

  const pid_t pair_pid = Spawn(ChildSocketpairInet);
  if (pair_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectSignal(pair_pid, SIGSYS, "socketpair(AF_INET)"))
    return 1;

  const pid_t netlink_pid = Spawn(ChildNetlink);
  if (netlink_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectSignal(netlink_pid, SIGSYS, "socket(AF_NETLINK)"))
    return 1;

  const pid_t packet_pid = Spawn(ChildPacket);
  if (packet_pid < 0) {
    std::cerr << "fork: " << std::strerror(errno) << std::endl;
    return 1;
  }
  if (!ExpectSignal(packet_pid, SIGSYS, "socket(AF_PACKET)"))
    return 1;

  std::cout << "test_seccomp OK\n";
  return 0;
}
