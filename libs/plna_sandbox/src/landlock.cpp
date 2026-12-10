#include "plna/sandbox/landlock.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

namespace plna::sandbox {
namespace {

int LandlockCreateRuleset(const landlock_ruleset_attr* attr, size_t size, std::uint32_t flags) {
  return static_cast<int>(::syscall(__NR_landlock_create_ruleset, attr, size, flags));
}

int LandlockAddRule(int ruleset_fd,
                    enum landlock_rule_type type,
                    const void* rule_attr,
                    std::uint32_t flags) {
  return static_cast<int>(::syscall(__NR_landlock_add_rule, ruleset_fd, type, rule_attr, flags));
}

int LandlockRestrictSelf(int ruleset_fd, std::uint32_t flags) {
  return static_cast<int>(::syscall(__NR_landlock_restrict_self, ruleset_fd, flags));
}

std::uint64_t AccessFor(std::string_view mode) {
  const std::uint64_t ro =
      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
  // ipc: connect to AF_UNIX under the path (needs WRITE_FILE) — no create.
  const std::uint64_t ipc =
      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_WRITE_FILE;
  const std::uint64_t rw = ro | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                           LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
                           LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR;
  if (mode == "rw")
    return rw;
  if (mode == "ipc")
    return ipc;
  if (mode == "ro")
    return ro;
  return 0;
}

// Landlock rejects directory-only rights on non-directories (EINVAL),
// e.g. /dev/null with MAKE_REG / READ_DIR.
std::uint64_t MaskForInode(std::uint64_t wanted, mode_t mode) {
  constexpr std::uint64_t kFile = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                                  LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
  constexpr std::uint64_t kDir =
      LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
      LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_EXECUTE |
      LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;

  if (S_ISDIR(mode))
    return wanted & kDir;
  // Regular files, symlinks, char/block devices, sockets, fifos.
  return wanted & kFile;
}

}  // namespace

bool LandlockSupported() {
  const int abi = LandlockCreateRuleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  return abi >= 1;
}

bool ApplyLandlock(const std::vector<PathRule>& rules, std::string& error) {
  if (!LandlockSupported()) {
    error = "landlock not supported by kernel";
    return false;
  }

  landlock_ruleset_attr attr{};
  attr.handled_access_fs =
      LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
      LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
      LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_TRUNCATE;

  const int ruleset = LandlockCreateRuleset(&attr, sizeof(attr), 0);
  if (ruleset < 0) {
    error = std::string("landlock_create_ruleset: ") + std::strerror(errno);
    return false;
  }

  for (const auto& r : rules) {
    if (r.access == "none")
      continue;
    const std::uint64_t wanted = AccessFor(r.access);
    if (wanted == 0)
      continue;

    const int fd = ::open(r.path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) {
      continue;  // optional / missing paths
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
      ::close(fd);
      continue;
    }
    const std::uint64_t allowed = MaskForInode(wanted, st.st_mode);
    if (allowed == 0) {
      ::close(fd);
      continue;
    }

    landlock_path_beneath_attr path_attr{};
    path_attr.allowed_access = allowed;
    path_attr.parent_fd = fd;
    if (LandlockAddRule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0) != 0) {
      const int err = errno;
      ::close(fd);
      // Incompatible inode/rights (e.g. leftover edge cases) — skip path.
      if (err == EINVAL)
        continue;
      ::close(ruleset);
      error = std::string("landlock_add_rule(") + r.path + "): " + std::strerror(err);
      return false;
    }
    ::close(fd);
  }

  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    error = std::string("PR_SET_NO_NEW_PRIVS: ") + std::strerror(errno);
    ::close(ruleset);
    return false;
  }

  if (LandlockRestrictSelf(ruleset, 0) != 0) {
    error = std::string("landlock_restrict_self: ") + std::strerror(errno);
    ::close(ruleset);
    return false;
  }
  ::close(ruleset);
  return true;
}

bool ApplyStoreStagingLandlock(const std::string& staging_dir,
                               const std::string& publisher_trust_dir,
                               bool require_landlock,
                               std::string& error) {
  if (staging_dir.empty() || publisher_trust_dir.empty()) {
    error = "DENIED: staging/publisher paths required";
    return false;
  }
  if (!LandlockSupported()) {
    error = "landlock not supported by kernel";
    return !require_landlock;
  }
  std::vector<PathRule> rules = {
      {staging_dir, "ro"},
      {publisher_trust_dir, "ro"},
  };
  return ApplyLandlock(rules, error);
}

}  // namespace plna::sandbox
