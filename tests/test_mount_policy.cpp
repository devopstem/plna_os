#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#include "plna/sandbox/mount.hpp"
#include "plna/sandbox/namespace.hpp"

namespace fs = std::filesystem;

namespace {

bool MountinfoHasNoexec(const std::string& path) {
  std::ifstream in("/proc/self/mountinfo");
  if (!in) return false;
  std::string line;
  while (std::getline(in, line)) {
    // mountinfo: ... mountpoint ... - fstype source superopts
    const auto dash = line.find(" - ");
    if (dash == std::string::npos) continue;
    // Field 5 is mountpoint (space-separated from start after id fields).
    // Simpler: look for " path " and "noexec" in the same line.
    if (line.find(" " + path + " ") == std::string::npos &&
        line.find(" " + path + " -") == std::string::npos) {
      // also accept exact suffix before " - "
      const auto pos = line.find(path);
      if (pos == std::string::npos) continue;
    }
    if (line.find(path) != std::string::npos &&
        line.find("noexec") != std::string::npos) {
      return true;
    }
  }
  return false;
}

int Child() {
  std::string err;
  plna::sandbox::NamespaceConfig ns{
      .user_ns = true,
      .mount_ns = true,
      .pid_ns = false,
      .net_ns = false,
  };
  if (!plna::sandbox::EnterNamespaces(ns, err)) {
    std::cerr << "namespace: " << err << "\n";
    return 2;
  }

  const fs::path tmp = fs::temp_directory_path() / "plna-mount-policy-test";
  const fs::path root = tmp / "root";
  const fs::path pkg = root / "apps" / "demo";
  const fs::path data = root / "data" / "apps" / "demo";
  fs::create_directories(pkg);
  fs::create_directories(data);
  fs::create_directories(root / "system");
  fs::create_directories(root / "plna");
  {
    std::ofstream(pkg / "marker.txt") << "code\n";
    std::ofstream(data / "state.txt") << "rw\n";
  }

  if (!plna::sandbox::SetupAppMounts(root.string(), pkg.string(), data.string(),
                                    err)) {
    std::cerr << "SetupAppMounts: " << err << "\n";
    return 3;
  }

  // Resolve canonical path as it appears in mountinfo.
  std::error_code ec;
  const std::string data_canon = fs::weakly_canonical(data, ec).string();
  if (ec) {
    std::cerr << "canonical data: " << ec.message() << "\n";
    return 4;
  }
  if (!MountinfoHasNoexec(data_canon) && !MountinfoHasNoexec(data.string())) {
    std::cerr << "data cell missing noexec in mountinfo for " << data_canon
              << "\n";
    // Dump matching lines for diagnosis.
    std::ifstream in("/proc/self/mountinfo");
    std::string line;
    while (std::getline(in, line)) {
      if (line.find("plna-mount-policy-test") != std::string::npos) {
        std::cerr << "  " << line << "\n";
      }
    }
    return 5;
  }
  return 0;
}

}

int main() {
  const pid_t pid = ::fork();
  if (pid < 0) {
    std::cerr << "fork failed\n";
    return 1;
  }
  if (pid == 0) {
    const int rc = Child();
    // Best-effort cleanup of temp tree (may fail on busy mounts).
    std::error_code ec;
    fs::remove_all(fs::temp_directory_path() / "plna-mount-policy-test", ec);
    _exit(rc);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0) {
    std::cerr << "waitpid failed\n";
    return 1;
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    std::cerr << "child failed status=" << st
              << " exit=" << (WIFEXITED(st) ? WEXITSTATUS(st) : -1) << "\n";
    return 1;
  }
  std::cout << "test_mount_policy OK\n";
  return 0;
}
