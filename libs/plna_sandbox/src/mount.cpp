#include "plna/sandbox/mount.hpp"

#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace plna::sandbox {
namespace fs = std::filesystem;

namespace {

bool PathIsMountpoint(std::string_view mountpoint) {
  std::ifstream in("/proc/self/mountinfo");
  if (!in) return false;
  const std::string needle = " " + std::string(mountpoint) + " ";
  std::string line;
  while (std::getline(in, line)) {
    if (line.find(needle) != std::string::npos) return true;
  }
  // Also accept non-empty dir as weak signal for FUSE that remounts oddly.
  std::error_code ec;
  if (!fs::is_empty(mountpoint, ec) && !ec) return true;
  return false;
}

}

bool MountSquashfuse(std::string_view image, std::string_view mountpoint,
                     std::string_view squashfuse_bin, std::string& error) {
  fs::create_directories(mountpoint);
  if (!fs::exists(image)) {
    error = "squashfs image missing";
    return false;
  }
  if (squashfuse_bin.empty() || !fs::exists(squashfuse_bin)) {
    error = "squashfuse binary not found";
    return false;
  }

  const pid_t pid = ::fork();
  if (pid < 0) {
    error = "fork failed for squashfuse";
    return false;
  }
  if (pid == 0) {
    // -f keeps fuse in foreground in the child; parent does not wait forever.
    // Prefer daemonizing default: exec without -f so child usually exits after
    // daemonize. If it stays foreground, parent times out via poll below.
    std::vector<char*> argv;
    std::string bin{squashfuse_bin};
    std::string img{image};
    std::string mnt{mountpoint};
    argv.push_back(bin.data());
    argv.push_back(img.data());
    argv.push_back(mnt.data());
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
  }

  // Poll for mount readiness; do not block forever on a foreground FUSE.
  for (int i = 0; i < 100; ++i) {
    int status = 0;
    const pid_t w = ::waitpid(pid, &status, WNOHANG);
    if (w == pid) {
      if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        error = "squashfuse exited " + std::to_string(WEXITSTATUS(status));
        return false;
      }
      // Child exited 0 (daemonized) — still need mount visible.
    } else if (w < 0 && errno != ECHILD) {
      error = std::string("waitpid: ") + std::strerror(errno);
      return false;
    }
    if (PathIsMountpoint(mountpoint)) return true;
    ::usleep(20000);
  }

  // Timed out with empty mount — fail closed (do not pretend success).
  int status = 0;
  ::waitpid(pid, &status, WNOHANG);
  error = "squashfuse mount not ready (timeout)";
  return false;
}

bool UnmountFuse(std::string_view mountpoint, std::string& error) {
  const std::vector<std::string> bins = {"/usr/bin/fusermount3",
                                         "/bin/fusermount3",
                                         "/usr/bin/fusermount", "/bin/fusermount"};
  for (const auto& bin : bins) {
    if (!fs::exists(bin)) continue;
    const pid_t pid = ::fork();
    if (pid < 0) continue;
    if (pid == 0) {
      std::string b{bin};
      std::string m{mountpoint};
      char* argv[] = {b.data(), const_cast<char*>("-u"), m.data(), nullptr};
      ::execv(argv[0], argv);
      _exit(127);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0) {
      return true;
    }
  }
  error = "fusermount failed";
  return false;
}

bool SetupAppMounts(std::string_view package_root, std::string_view data_dir,
                    std::string& error) {
  if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
    if (errno != EINVAL && errno != EPERM) {
      error = std::string("MS_PRIVATE: ") + std::strerror(errno);
      return false;
    }
  }

  if (!package_root.empty() && fs::exists(package_root)) {
    const std::string pr{package_root};
    if (::mount(pr.c_str(), pr.c_str(), nullptr, MS_BIND | MS_REC, nullptr) ==
        0) {
      ::mount(nullptr, pr.c_str(), nullptr,
              MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV | MS_NOSUID, nullptr);
    }
  }

  if (!data_dir.empty()) {
    fs::create_directories(data_dir);
  }
  return true;
}

}
