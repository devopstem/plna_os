#include "plna/harden/security_epoch.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <mutex>
#include <regex>

#include <nlohmann/json.hpp>

namespace plna::harden {
namespace fs = std::filesystem;

namespace {

std::mutex g_epoch_mu;
const std::regex kPkgRe("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$");

enum class StoreState { Missing, Ok, Corrupt };

bool PathUnderRoot(const fs::path& root, const fs::path& cand) {
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(root, ec);
  if (ec || root_c.empty()) return false;
  const fs::path cand_c = fs::weakly_canonical(cand, ec);
  if (ec || cand_c.empty()) return false;
  auto rs = root_c.lexically_normal().string();
  const auto cs = cand_c.lexically_normal().string();
  if (cs == rs) return true;
  if (!rs.empty() && rs.back() != '/') rs.push_back('/');
  return cs.rfind(rs, 0) == 0;
}

bool JoinUnder(const fs::path& root, const fs::path& rel, fs::path* out) {
  if (!out || rel.empty() || rel.is_absolute()) return false;
  if (rel.generic_string().find("..") != std::string::npos) return false;
  const fs::path cand = root / rel;
  if (!PathUnderRoot(root, cand)) return false;
  *out = cand;
  return true;
}

StoreState LoadStore(const fs::path& path, nlohmann::json* out) {
  if (!out) return StoreState::Corrupt;
  *out = nlohmann::json::object();
  std::error_code ec;
  if (!fs::exists(path, ec) || ec) {
    if (ec && ec != std::errc::no_such_file_or_directory) return StoreState::Corrupt;
    return StoreState::Missing;
  }
  if (!fs::is_regular_file(path, ec) || ec) return StoreState::Corrupt;
  std::ifstream in(path);
  if (!in) return StoreState::Corrupt;
  try {
    auto j = nlohmann::json::parse(in);
    if (!j.is_object()) return StoreState::Corrupt;
    if (j.contains("by_package") && !j["by_package"].is_object()) {
      return StoreState::Corrupt;
    }
    *out = std::move(j);
    return StoreState::Ok;
  } catch (...) {
    return StoreState::Corrupt;
  }
}

bool WriteStore0600(const fs::path& path, const nlohmann::json& j) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  const auto tmp = path.string() + ".tmp";
  {
    std::ofstream o(tmp, std::ios::trunc);
    if (!o) return false;
    o << j.dump(2) << "\n";
    if (!o) return false;
  }
  if (::chmod(tmp.c_str(), 0600) != 0) {
    fs::remove(tmp, ec);
    return false;
  }
  fs::rename(tmp, path, ec);
  return !ec;
}

bool PackageIdOk(std::string_view id) {
  return std::regex_match(std::string(id), kPkgRe);
}

}  // namespace

std::int64_t GetPackageSecurityEpoch(const fs::path& sysroot,
                                     std::string_view package_id) {
  if (!PackageIdOk(package_id)) return 0;
  std::lock_guard lock(g_epoch_mu);
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "security_epoch.json",
                 &path)) {
    return -1;  // path jail failure — callers must treat as error via Check
  }
  nlohmann::json j;
  const auto st = LoadStore(path, &j);
  if (st == StoreState::Corrupt) return -1;
  if (st == StoreState::Missing) return 0;
  if (!j.contains("by_package") || !j["by_package"].is_object()) return 0;
  const auto& bp = j["by_package"];
  if (!bp.contains(std::string(package_id))) return 0;
  try {
    return bp[std::string(package_id)].get<std::int64_t>();
  } catch (...) {
    return -1;
  }
}

EpochResult CheckPackageSecurityEpoch(const fs::path& sysroot,
                                      std::string_view package_id,
                                      std::int64_t package_epoch) {
  EpochResult r;
  if (!PackageIdOk(package_id)) {
    r.error = "DENIED: package id";
    return r;
  }
  if (package_epoch < 0) {
    r.error = "DENIED: min_security_epoch";
    return r;
  }
  const auto wm = GetPackageSecurityEpoch(sysroot, package_id);
  if (wm < 0) {
    r.error = "DENIED: security_epoch store";
    return r;
  }
  r.watermark = wm;
  if (package_epoch < wm) {
    r.error = "DENIED: min_security_epoch rollback";
    return r;
  }
  r.ok = true;
  return r;
}

EpochResult RaisePackageSecurityEpoch(const fs::path& sysroot,
                                      std::string_view package_id,
                                      std::int64_t package_epoch,
                                      std::int64_t now_unix) {
  EpochResult r;
  if (!PackageIdOk(package_id)) {
    r.error = "DENIED: package id";
    return r;
  }
  if (package_epoch < 0) {
    r.error = "DENIED: min_security_epoch";
    return r;
  }
  std::lock_guard lock(g_epoch_mu);
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "security_epoch.json",
                 &path)) {
    r.error = "DENIED: epoch path";
    return r;
  }
  nlohmann::json j;
  const auto st = LoadStore(path, &j);
  if (st == StoreState::Corrupt) {
    r.error = "DENIED: security_epoch corrupt";
    return r;
  }
  if (st == StoreState::Missing) {
    j = nlohmann::json::object();
  }
  if (!j.contains("by_package") || !j["by_package"].is_object()) {
    j["by_package"] = nlohmann::json::object();
  }
  std::int64_t cur = 0;
  if (j["by_package"].contains(std::string(package_id))) {
    try {
      cur = j["by_package"][std::string(package_id)].get<std::int64_t>();
    } catch (...) {
      r.error = "DENIED: security_epoch corrupt";
      return r;
    }
  }
  if (package_epoch < cur) {
    r.watermark = cur;
    r.error = "DENIED: min_security_epoch rollback";
    return r;
  }
  const auto next = package_epoch > cur ? package_epoch : cur;
  j["by_package"][std::string(package_id)] = next;
  j["updated_at"] = now_unix;
  if (!WriteStore0600(path, j)) {
    r.error = "DENIED: persist epoch";
    return r;
  }
  r.ok = true;
  r.watermark = next;
  return r;
}

}  // namespace plna::harden
