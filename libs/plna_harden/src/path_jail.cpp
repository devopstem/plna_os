#include "plna/harden/path_jail.hpp"

#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace plna::harden {
namespace fs = std::filesystem;

bool PathUnderRoot(const fs::path& root, const fs::path& cand) {
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(root, ec);
  if (ec || root_c.empty())
    return false;
  const fs::path cand_c = fs::weakly_canonical(cand, ec);
  if (ec || cand_c.empty())
    return false;
  auto rs = root_c.lexically_normal().string();
  const auto cs = cand_c.lexically_normal().string();
  if (cs == rs)
    return true;
  if (!rs.empty() && rs.back() != '/')
    rs.push_back('/');
  return cs.rfind(rs, 0) == 0;
}

bool JoinUnder(const fs::path& root, const fs::path& rel, fs::path* out) {
  if (!out || rel.empty() || rel.is_absolute())
    return false;
  const auto s = rel.generic_string();
  if (s.find("..") != std::string::npos)
    return false;
  const fs::path cand = root / rel;
  if (!PathUnderRoot(root, cand))
    return false;
  *out = cand;
  return true;
}

bool ReadFileUnderNoFollow(const fs::path& root,
                           std::string_view rel_posix,
                           std::string* out,
                           bool* missing) {
  if (!out || rel_posix.empty() || rel_posix.front() == '/')
    return false;
  if (rel_posix.find("..") != std::string_view::npos)
    return false;
  if (missing)
    *missing = false;

  // Lexical jail first (fail closed before any open).
  fs::path jailed;
  if (!JoinUnder(root, fs::path(std::string(rel_posix)), &jailed))
    return false;

  const int root_fd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (root_fd < 0)
    return false;

  // Walk components with O_NOFOLLOW so a symlink cannot escape the jail.
  std::vector<std::string> parts;
  {
    std::string cur;
    for (char ch : rel_posix) {
      if (ch == '/') {
        if (!cur.empty()) {
          parts.push_back(cur);
          cur.clear();
        }
        continue;
      }
      cur.push_back(ch);
    }
    if (!cur.empty())
      parts.push_back(cur);
  }
  if (parts.empty()) {
    ::close(root_fd);
    return false;
  }
  for (const auto& p : parts) {
    if (p.empty() || p == "." || p == ".." || p.find('/') != std::string::npos) {
      ::close(root_fd);
      return false;
    }
  }

  int dir_fd = root_fd;
  for (size_t i = 0; i + 1 < parts.size(); ++i) {
    const int next =
        ::openat(dir_fd, parts[i].c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir_fd != root_fd)
      ::close(dir_fd);
    if (next < 0) {
      ::close(root_fd);
      if (missing && errno == ENOENT)
        *missing = true;
      return false;
    }
    dir_fd = next;
  }

  const int fd = ::openat(dir_fd, parts.back().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd != root_fd)
    ::close(dir_fd);
  ::close(root_fd);
  if (fd < 0) {
    if (missing && errno == ENOENT)
      *missing = true;
    return false;
  }

  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    ::close(fd);
    return false;
  }
  // Cap absurd sizes (epoch/rooms JSON is tiny).
  constexpr off_t kMax = 1 << 20;
  if (st.st_size > kMax) {
    ::close(fd);
    return false;
  }
  out->assign(static_cast<size_t>(st.st_size), '\0');
  size_t got = 0;
  while (got < out->size()) {
    const ssize_t n = ::read(fd, out->data() + got, out->size() - got);
    if (n < 0) {
      ::close(fd);
      out->clear();
      return false;
    }
    if (n == 0)
      break;
    got += static_cast<size_t>(n);
  }
  ::close(fd);
  out->resize(got);
  return true;
}

bool WriteJsonAtomic0600(const fs::path& path, const nlohmann::json& j) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  const auto tmp = path.string() + ".tmp";
  {
    std::ofstream o(tmp, std::ios::trunc);
    if (!o)
      return false;
    o << j.dump(2) << "\n";
    if (!o)
      return false;
  }
  if (::chmod(tmp.c_str(), 0600) != 0) {
    fs::remove(tmp, ec);
    return false;
  }
  fs::rename(tmp, path, ec);
  return !ec;
}

}  // namespace plna::harden
