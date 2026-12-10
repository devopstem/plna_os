#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll.hpp"

namespace plna::catalog {

struct EnrollAppResolved {
  std::string id;
  std::string version;
  std::string publisher;
  std::string expect_sha256;
  std::filesystem::path pkg_dir;
  std::filesystem::path publisher_pub;
};

// plna://hub/pkgs/<name> → hub_store/pkgs/<name> when that directory exists,
// otherwise hub_store/<name> (legacy enroll layout).
// https:// denied at resolve (stage into hub store offline).
EnrollValidation ResolveHubPackageUrl(std::string_view url,
                                      const std::filesystem::path& hub_store,
                                      std::filesystem::path* out_dir);

// sha256 of content.sqfs must match enroll entry (fail closed).
EnrollValidation VerifyPackageContentSha256(const std::filesystem::path& pkg_dir,
                                            std::string_view expect_sha256_hex);

// Resolve + hash + publisher key path under sysroot/plna/keys/publishers/.
EnrollValidation ResolveEnrollApp(const nlohmann::json& app,
                                  const std::filesystem::path& hub_store,
                                  const std::filesystem::path& sysroot,
                                  EnrollAppResolved* out);

// Manifest package/version must match enroll id/version.
EnrollValidation MatchManifestIdentity(const std::filesystem::path& pkg_dir,
                                       std::string_view expect_id,
                                       std::string_view expect_version,
                                       std::string_view expect_publisher);

}  // namespace plna::catalog
