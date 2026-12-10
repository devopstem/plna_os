// Headless fail-closed checks for hub-dashboard store commands.
// Security by devopstem. No broker is required. Live ipcd is not invoked.
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/harden/policy.hpp"

#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

namespace {

struct Captured {
  int code = 127;
  std::string out;
  std::string err;
};

void Require(bool ok, const std::string& msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

std::string Blob(const Captured& c) {
  return c.out + "\n" + c.err;
}

bool HasDenied(const Captured& c) {
  return Blob(c).find("DENIED") != std::string::npos;
}

bool LooksLikeCatalog(const std::string& s) {
  const auto start = s.find_first_not_of(" \n\r\t");
  return start != std::string::npos && s[start] == '[';
}

Captured Exec(const fs::path& bin, const std::vector<std::string>& args) {
  int out_fd[2] = {-1, -1};
  int err_fd[2] = {-1, -1};
  Captured cap;
  if (::pipe(out_fd) != 0 || ::pipe(err_fd) != 0)
    return cap;
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(out_fd[0]);
    ::close(out_fd[1]);
    ::close(err_fd[0]);
    ::close(err_fd[1]);
    return cap;
  }
  if (pid == 0) {
    ::dup2(out_fd[1], STDOUT_FILENO);
    ::dup2(err_fd[1], STDERR_FILENO);
    ::close(out_fd[0]);
    ::close(out_fd[1]);
    ::close(err_fd[0]);
    ::close(err_fd[1]);
    ::unsetenv("PLNA_CAP_TOKEN");
    ::unsetenv("PLNA_SYSROOT");
    ::unsetenv("WAYLAND_DISPLAY");
    ::unsetenv("DISPLAY");
    std::vector<std::string> owned = args;
    std::vector<char*> av;
    av.push_back(const_cast<char*>(bin.c_str()));
    for (auto& s : owned)
      av.push_back(s.data());
    av.push_back(nullptr);
    ::execv(bin.c_str(), av.data());
    _exit(127);
  }
  ::close(out_fd[1]);
  ::close(err_fd[1]);
  bool out_open = true;
  bool err_open = true;
  while (out_open || err_open) {
    pollfd pfds[2];
    nfds_t n = 0;
    int oi = -1;
    int ei = -1;
    if (out_open) {
      oi = static_cast<int>(n);
      pfds[n++] = pollfd{out_fd[0], POLLIN, 0};
    }
    if (err_open) {
      ei = static_cast<int>(n);
      pfds[n++] = pollfd{err_fd[0], POLLIN, 0};
    }
    const int pr = ::poll(pfds, n, 5000);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (pr == 0) {
      ::kill(pid, SIGKILL);
      break;
    }
    auto take = [](pollfd p, int fd, std::string* dest, bool* open) {
      if ((p.revents & (POLLIN | POLLHUP | POLLERR)) == 0)
        return;
      char buf[1024];
      const ssize_t r = ::read(fd, buf, sizeof buf);
      if (r > 0)
        dest->append(buf, static_cast<size_t>(r));
      else
        *open = false;
    };
    if (oi >= 0)
      take(pfds[oi], out_fd[0], &cap.out, &out_open);
    if (ei >= 0)
      take(pfds[ei], err_fd[0], &cap.err, &err_open);
  }
  ::close(out_fd[0]);
  ::close(err_fd[0]);
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) {
    cap.code = 127;
    return cap;
  }
  cap.code = WEXITSTATUS(status);
  return cap;
}

void AssertOemAllowlist() {
  Require(plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.STORE_WRITE"),
          "dashboard STORE_WRITE");
  Require(plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.ENROLL_MINT"),
          "dashboard ENROLL_MINT");
  Require(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                  "plna.permission.ENROLL_CONSUME"),
          "dashboard ENROLL_CONSUME denied");
  Require(
      !plna::harden::OemPermAllowedForPackage("com.plna.club.room", "plna.permission.STORE_WRITE"),
      "club.room STORE_WRITE");
  Require(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                  "plna.permission.VOICE_RAW"),
          "dashboard VOICE_RAW");
  Require(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                  "plna.permission.STORE_READ"),
          "dashboard STORE_READ is not OEM");
  auto spawn_keeps = [](const char* pkg, const char* perm) {
    if (!plna::harden::IsOemRestrictedPermission(perm))
      return true;
    return plna::harden::OemPermAllowedForPackage(pkg, perm);
  };
  Require(spawn_keeps("com.plna.hub.dashboard", "plna.permission.STORE_WRITE"),
          "spawn keeps dashboard STORE_WRITE");
  Require(spawn_keeps("com.plna.hub.dashboard", "plna.permission.ENROLL_MINT"),
          "spawn keeps dashboard ENROLL_MINT");
  Require(spawn_keeps("com.plna.hub.dashboard", "plna.permission.NOTIFY"),
          "spawn keeps ordinary perm");
  Require(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.GPIO_CONTROL"),
          "spawn drops other OEM");
  Require(!spawn_keeps("com.plna.club.room", "plna.permission.STORE_WRITE"),
          "spawn drops STORE_WRITE for other packages");
}

}  // namespace

int main() {
  AssertOemAllowlist();

  const char* bin_env = std::getenv("PLNA_HUB_DASHBOARD_BIN");
  const fs::path bin = bin_env ? fs::path(bin_env) : fs::path("apps/hub_dashboard/hub-dashboard");
  if (!fs::is_regular_file(bin)) {
    std::cerr << "SKIP: hub-dashboard not found at " << bin << "\n";
    return 77;
  }

  // Physical path so ancestor symlinks are not part of the ingest argument.
  plna::test::PrivateTmpDir tmpdir("plna-hub-dash");
  std::error_code ec;
  const fs::path root = fs::canonical(tmpdir.path, ec);
  Require(!ec, "canonical tmp");
  const fs::path seed = root / "plna" / "seed-packages";
  const fs::path pkg = seed / "com.plna.club.room-0.1.0.plna";
  fs::create_directories(pkg, ec);
  Require(!ec, "seed package dir");
  const fs::path link = seed / "link.plna";
  fs::create_directory_symlink(pkg, link, ec);
  Require(!ec, "symlink seed");

  const fs::path root2 = fs::canonical(tmpdir.path, ec) / "sys-link";
  fs::create_directories(root2 / "plna", ec);
  const fs::path outside = root / "outside-seed";
  fs::create_directories(outside / "pkg.plna", ec);
  fs::create_directory_symlink(outside, root2 / "plna" / "seed-packages", ec);
  Require(!ec, "symlink seed-packages");

  const std::string token = "not-a-real-token";
  const std::string root_s = root.string();

  {
    const auto c = Exec(bin, {"--store-list", "--root", root_s});
    Require(c.code != 0, "missing token list must fail");
    Require(HasDenied(c), "missing token list DENIED");
    Require(!LooksLikeCatalog(c.out), "missing token must not print a catalog");
    Require(Blob(c).find("connect failed") == std::string::npos, "no ipc without token");
    Require(Blob(c).find("stored.sock") == std::string::npos, "no stored.sock");
  }
  {
    const auto c = Exec(bin, {"--store-install", "com.plna.club.room", "0.1.0", "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "missing token install");
    Require(Blob(c).find("connect failed") == std::string::npos, "install no ipc");
  }
  {
    const auto c = Exec(bin, {"--store-ingest", pkg.string(), "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "missing token ingest");
    Require(Blob(c).find("missing capability token") != std::string::npos,
            "ingest names missing token");
    Require(Blob(c).find("connect failed") == std::string::npos, "ingest no ipc");
  }
  {
    const auto c = Exec(bin,
                        {"--store-ingest",
                         "plna/seed-packages/com.plna.club.room-0.1.0.plna",
                         "--token",
                         token,
                         "--root",
                         root_s});
    Require(c.code != 0 && HasDenied(c), "relative ingest");
    Require(Blob(c).find("connect failed") == std::string::npos, "relative no ipc");
  }
  {
    const std::string nasty =
        (seed / ".." / "seed-packages" / "com.plna.club.room-0.1.0.plna").string();
    Require(nasty.find("..") != std::string::npos, "fixture contains ..");
    const auto c = Exec(bin, {"--store-ingest", nasty, "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), ".. ingest");
    Require(Blob(c).find("connect failed") == std::string::npos, ".. no ipc");
  }
  {
    const auto c = Exec(
        bin, {"--store-ingest", (root / "evil.plna").string(), "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "outside ingest");
    Require(Blob(c).find("connect failed") == std::string::npos, "outside no ipc");
  }
  {
    const auto c = Exec(bin, {"--store-ingest", link.string(), "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "symlink ingest");
    Require(Blob(c).find("symlink") != std::string::npos, "symlink reason");
    Require(Blob(c).find("connect failed") == std::string::npos, "symlink no ipc");
  }
  {
    const fs::path via = root2 / "plna" / "seed-packages" / "pkg.plna";
    const auto c =
        Exec(bin, {"--store-ingest", via.string(), "--token", token, "--root", root2.string()});
    Require(c.code != 0 && HasDenied(c), "seed-packages symlink");
    Require(Blob(c).find("connect failed") == std::string::npos, "seed link no ipc");
  }
  {
    const auto c =
        Exec(bin, {"--store-install", "../x", "0.1.0", "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "bad id");
    Require(Blob(c).find("id/version") != std::string::npos, "id/version reason");
    Require(Blob(c).find("connect failed") == std::string::npos, "bad id no ipc");
  }
  {
    const auto c = Exec(
        bin,
        {"--store-install", "com.plna.club.room", "1.0/../x", "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "bad version");
    Require(Blob(c).find("connect failed") == std::string::npos, "bad version no ipc");
  }
  {
    // Valid id/version reaches ipcd under this sysroot and fails closed.
    // Headless deny emits allowlisted literals only (no sysroot echo / S5145).
    const auto c = Exec(
        bin,
        {"--store-install", "com.plna.club.room", "0.1.0", "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "install without ipcd fails");
    const std::string blob = Blob(c);
    Require(blob.find("/run/plna-app-ipc/ipcd.sock") != std::string::npos, "ipcd sock");
    Require(blob.find("stored.sock") == std::string::npos, "install not stored.sock");
    Require(!LooksLikeCatalog(c.out), "install failure is not a catalog");
  }
  {
    const auto c = Exec(bin, {"--store-list", "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "list without ipcd fails");
    Require(!LooksLikeCatalog(c.out), "failed list is not a catalog");
    Require(Blob(c).find("/run/plna-app-ipc/ipcd.sock") != std::string::npos, "list uses ipcd");
    Require(Blob(c).find("stored.sock") == std::string::npos, "list not stored.sock");
  }
  {
    const auto c = Exec(bin, {"--store-ingest", pkg.string(), "--token", token, "--root", root_s});
    Require(c.code != 0 && HasDenied(c), "ingest without ipcd fails");
    Require(Blob(c).find("/run/plna-app-ipc/ipcd.sock") != std::string::npos, "ingest uses ipcd");
    Require(Blob(c).find("stored.sock") == std::string::npos, "ingest not stored.sock");
  }

  std::cout << "test_hub_dashboard_store OK\n";
  return 0;
}
