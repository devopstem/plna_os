#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace plna::shell {

// Fail-closed: candidate must resolve under weakly_canonical(root).
// Rejects any ".." segment and paths that escape root after canonicalization.
inline bool PathUnderSysroot(std::string_view root, const std::filesystem::path& candidate) {
  namespace fs = std::filesystem;
  if (root.empty() || candidate.empty())
    return false;
  // Explicit traversal reject (Sonar S2083 sanitizer signal) before resolve.
  const auto raw = candidate.generic_string();
  if (raw.find("..") != std::string::npos)
    return false;
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(fs::path(std::string(root)), ec);
  if (ec || root_c.empty())
    return false;
  const fs::path cand_c = fs::weakly_canonical(candidate, ec);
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

// Join root/rel and verify the result stays under sysroot (no .. escape).
inline bool JoinUnderSysroot(std::string_view root,
                             const std::filesystem::path& rel,
                             std::filesystem::path* out) {
  namespace fs = std::filesystem;
  if (!out || rel.empty() || rel.is_absolute())
    return false;
  const std::string s = rel.generic_string();
  if (s.find("..") != std::string::npos)
    return false;
  const fs::path cand = fs::path(std::string(root)) / rel;
  if (!PathUnderSysroot(root, cand))
    return false;
  *out = cand;
  return true;
}

inline bool PathAbsent(const std::filesystem::path& cand) {
  namespace fs = std::filesystem;
  std::error_code ec;
  const auto st = fs::symlink_status(cand, ec);
  if (ec == std::errc::no_such_file_or_directory)
    return true;
  if (ec)
    return false;
  return st.type() == fs::file_type::not_found;
}

// Fail closed: return false if the path still exists after remove.
inline bool RemoveUnderSysroot(std::string_view root, const std::filesystem::path& rel) {
  namespace fs = std::filesystem;
  fs::path cand;
  if (!JoinUnderSysroot(root, rel, &cand))
    return false;
  if (PathAbsent(cand))
    return true;
  std::error_code ec;
  fs::remove(cand, ec);
  if (ec && ec != std::errc::no_such_file_or_directory)
    return false;
  return PathAbsent(cand);
}

inline bool RemoveAllUnderSysroot(std::string_view root, const std::filesystem::path& rel) {
  namespace fs = std::filesystem;
  fs::path cand;
  if (!JoinUnderSysroot(root, rel, &cand))
    return false;
  if (PathAbsent(cand))
    return true;
  std::error_code ec;
  fs::remove_all(cand, ec);
  if (ec && ec != std::errc::no_such_file_or_directory)
    return false;
  return PathAbsent(cand);
}

}  // namespace plna::shell
