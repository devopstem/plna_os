#include "plna/sandbox/mount.hpp"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace plna::sandbox {
namespace fs = std::filesystem;

namespace {

bool PathIsMountpoint(std::string_view mountpoint) {
  std::ifstream in("/proc/self/mountinfo");
  if (!in)
    return false;
  const std::string needle = " " + std::string(mountpoint) + " ";
  std::string line;
  while (std::getline(in, line)) {
    if (line.find(needle) != std::string::npos)
      return true;
  }
  std::error_code ec;
  if (!fs::is_empty(mountpoint, ec) && !ec)
    return true;
  return false;
}

// Soft-fail bind remount: EPERM/EINVAL on host scaffold is OK (no CAP_SYS_ADMIN
// outside user ns). Inside a fresh user+mount ns, bind+remount usually works.
bool BindRemount(const std::string& path,
                 unsigned long extra_flags,
                 bool required,
                 std::string& error) {
  std::error_code ec;
  if (!fs::exists(path, ec) || ec) {
    if (required) {
      error = "missing path: " + path;
      return false;
    }
    return true;
  }
  if (::mount(path.c_str(), path.c_str(), nullptr, MS_BIND | MS_REC, nullptr) != 0) {
    if (errno == EPERM || errno == EINVAL || errno == EACCES) {
      if (!required)
        return true;
      error = "bind " + path + ": " + std::strerror(errno);
      return false;
    }
    error = "bind " + path + ": " + std::strerror(errno);
    return false;
  }
  if (::mount(nullptr, path.c_str(), nullptr, MS_BIND | MS_REMOUNT | extra_flags, nullptr) != 0) {
    if (errno == EPERM || errno == EINVAL || errno == EACCES) {
      if (!required)
        return true;
      error = "remount " + path + ": " + std::strerror(errno);
      return false;
    }
    error = "remount " + path + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

}  // namespace

bool MountSquashfuse(std::string_view image,
                     std::string_view mountpoint,
                     std::string_view squashfuse_bin,
                     std::string& error) {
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

  for (int i = 0; i < 100; ++i) {
    int status = 0;
    const pid_t w = ::waitpid(pid, &status, WNOHANG);
    if (w == pid) {
      if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        error = "squashfuse exited " + std::to_string(WEXITSTATUS(status));
        return false;
      }
    } else if (w < 0 && errno != ECHILD) {
      error = std::string("waitpid: ") + std::strerror(errno);
      return false;
    }
    if (PathIsMountpoint(mountpoint))
      return true;
    ::usleep(20000);
  }

  int status = 0;
  ::waitpid(pid, &status, WNOHANG);
  error = "squashfuse mount not ready (timeout)";
  return false;
}

bool UnmountFuse(std::string_view mountpoint, std::string& error) {
  const std::vector<std::string> bins = {
      "/usr/bin/fusermount3", "/bin/fusermount3", "/usr/bin/fusermount", "/bin/fusermount"};
  for (const auto& bin : bins) {
    if (!fs::exists(bin))
      continue;
    const pid_t pid = ::fork();
    if (pid < 0)
      continue;
    if (pid == 0) {
      std::string b{bin};
      std::string m{mountpoint};
      char* argv[] = {b.data(), const_cast<char*>("-u"), m.data(), nullptr};
      ::execv(argv[0], argv);
      _exit(127);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
      return true;
    }
  }
  error = "fusermount failed";
  return false;
}

bool SetupAppMounts(std::string_view sysroot,
                    std::string_view package_root,
                    std::string_view data_dir,
                    std::string& error) {
  if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
    // Host / locked CI runners: EPERM or EACCES without usable userns caps.
    if (errno != EINVAL && errno != EPERM && errno != EACCES) {
      error = std::string("MS_PRIVATE: ") + std::strerror(errno);
      return false;
    }
  }

  // Signed app code: readable + executable, not writable, no device/suid.
  if (!package_root.empty()) {
    if (!BindRemount(std::string(package_root),
                     MS_RDONLY | MS_NODEV | MS_NOSUID,
                     /*required=*/false,
                     error)) {
      return false;
    }
  }

  // RW cell: state only — never execute from /data (ADR-009).
  if (!data_dir.empty()) {
    fs::create_directories(data_dir);
    if (!BindRemount(std::string(data_dir),
                     MS_NODEV | MS_NOSUID | MS_NOEXEC,
                     /*required=*/true,
                     error)) {
      return false;
    }
  }

  // Soft RO for platform trees inside the app mount ns (scaffold stand-in
  // for dm-verity RO slots).
  if (!sysroot.empty()) {
    const std::string root{sysroot};
    if (!BindRemount(root + "/system",
                     MS_RDONLY | MS_NODEV | MS_NOSUID,
                     /*required=*/false,
                     error)) {
      return false;
    }
    if (!BindRemount(root + "/plna",
                     MS_RDONLY | MS_NODEV | MS_NOSUID,
                     /*required=*/false,
                     error)) {
      return false;
    }
  }

  return true;
}

}  // namespace plna::sandbox
