#include "plna/harden/ro_attest.hpp"

#include "plna/crypto/hash.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace plna::harden {
namespace {

std::string RelUnix(const fs::path& root, const fs::path& file) {
  std::error_code ec;
  const fs::path rel = fs::relative(file, root, ec);
  if (ec) return file.string();
  std::string s = rel.generic_string();
  return s;
}

void CollectFiles(const fs::path& /*root*/, const fs::path& dir,
                  std::vector<fs::path>& out) {
  std::error_code ec;
  if (!fs::is_directory(dir, ec) || ec) return;
  for (auto it = fs::recursive_directory_iterator(
           dir, fs::directory_options::skip_permission_denied, ec);
       it != fs::recursive_directory_iterator(); ++it) {
    if (ec) break;
    if (!it->is_regular_file(ec) || ec) continue;
    out.push_back(it->path());
  }
}

}

std::string ComputeRoManifestList(std::string_view root) {
  const fs::path r(root);
  std::vector<fs::path> files;
  CollectFiles(r, r / "plna" / "themes", files);
  CollectFiles(r, r / "plna" / "keys" / "publishers", files);
  std::sort(files.begin(), files.end());

  std::ostringstream oss;
  for (const auto& f : files) {
    try {
      const auto hex = plna::crypto::Sha512HexFile(f.string());
      if (hex.empty()) continue;
      oss << hex << "  " << RelUnix(r, f) << "\n";
    } catch (...) {
      continue;
    }
  }
  return oss.str();
}

bool WriteRoManifest(std::string_view root, std::string& error) {
  const fs::path r(root);
  const fs::path attest = r / "security" / "attest";
  std::error_code ec;
  fs::create_directories(attest, ec);
  if (ec) {
    error = "cannot create security/attest";
    return false;
  }

  const std::string list = ComputeRoManifestList(root);
  const fs::path list_path = attest / "ro_manifest.list";
  {
    std::ofstream out(list_path, std::ios::trunc);
    if (!out) {
      error = "cannot write ro_manifest.list";
      return false;
    }
    out << list;
  }

  std::vector<std::uint8_t> bytes(list.begin(), list.end());
  const std::string digest = plna::crypto::Sha512Hex(bytes);
  const fs::path dig_path = attest / "ro_manifest.sha512";
  {
    std::ofstream out(dig_path, std::ios::trunc);
    if (!out) {
      error = "cannot write ro_manifest.sha512";
      return false;
    }
    out << digest << "\n";
  }
  return true;
}

bool VerifyRoManifest(std::string_view root, std::string& detail) {
  const fs::path dig_path =
      fs::path(root) / "security" / "attest" / "ro_manifest.sha512";
  std::ifstream in(dig_path);
  if (!in) {
    detail = "missing security/attest/ro_manifest.sha512";
    return false;
  }
  std::string stored;
  std::getline(in, stored);
  while (!stored.empty() &&
         (stored.back() == '\r' || stored.back() == ' ' ||
          stored.back() == '\t')) {
    stored.pop_back();
  }
  if (stored.size() != 128) {
    detail = "ro_manifest.sha512 malformed";
    return false;
  }

  const std::string list = ComputeRoManifestList(root);
  std::vector<std::uint8_t> bytes(list.begin(), list.end());
  const std::string got = plna::crypto::Sha512Hex(bytes);
  if (!plna::crypto::SecureEqual(stored, got)) {
    detail = "ro_manifest.sha512 mismatch (RO tree changed)";
    return false;
  }
  detail = "ro_manifest.sha512 matches themes+publishers";
  return true;
}

bool MountPolicyOk(std::string_view root, bool require_assets,
                   std::string& detail) {
  const fs::path path =
      fs::path(root) / "data" / "system" / "mount_policy.json";
  std::ifstream in(path);
  if (!in) {
    detail = require_assets ? "missing data/system/mount_policy.json"
                            : "missing mount_policy.json (soft)";
    return !require_assets;
  }
  std::stringstream ss;
  ss << in.rdbuf();
  const std::string body = ss.str();
  const bool has_noexec = body.find("noexec") != std::string::npos;
  const bool has_ro = body.find("ro_slots") != std::string::npos ||
                      body.find("\"ro\"") != std::string::npos;
  if (!has_noexec || !has_ro) {
    detail = "mount_policy.json missing noexec/ro_slots contract";
    return false;
  }
  detail = "mount_policy.json present (RO slots + noexec cells)";
  return true;
}

}
