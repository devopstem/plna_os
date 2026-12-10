#include "plna/harden/path_jail.hpp"

#include <fstream>
#include <sys/stat.h>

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
