#include "plna/sandbox/mount.hpp"

#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace plna::sandbox {
namespace fs = std::filesystem;

namespace {

int ForkExec(const std::vector<std::string>& args) {
  const pid_t pid = ::fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
  }
  int status = 0;
  if (::waitpid(pid, &status, 0) < 0) return -1;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  return -1;
}

}  // namespace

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

  const int rc = ForkExec({std::string(squashfuse_bin), std::string(image),
                           std::string(mountpoint)});
  if (rc != 0) {
    error = "squashfuse mount failed (code " + std::to_string(rc) + ")";
    return false;
  }
  for (int i = 0; i < 50; ++i) {
    if (!fs::is_empty(mountpoint)) return true;
    ::usleep(20000);
  }
  return true;
}

bool UnmountFuse(std::string_view mountpoint, std::string& error) {
  const std::vector<std::string> bins = {"/usr/bin/fusermount3",
                                         "/bin/fusermount3",
                                         "/usr/bin/fusermount", "/bin/fusermount"};
  for (const auto& bin : bins) {
    if (!fs::exists(bin)) continue;
    if (ForkExec({bin, "-u", std::string(mountpoint)}) == 0) return true;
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

}  // namespace plna::sandbox
