#include "plna/catalog/enroll_apps.hpp"

#include <fstream>

#include "plna/crypto/hash.hpp"
#include "plna/manifest/manifest.hpp"

namespace plna::catalog {
namespace fs = std::filesystem;

EnrollValidation ResolveHubPackageUrl(std::string_view url,
                                      const fs::path& hub_store,
                                      fs::path* out_dir) {
  EnrollValidation v;
  if (!out_dir) {
    v.error = "out_dir required";
    return v;
  }
  constexpr std::string_view kPrefix = "plna://hub/pkgs/";
  if (url.rfind(kPrefix, 0) != 0) {
    v.error = "only plna://hub/pkgs/… allowed for install (stage https offline)";
    return v;
  }
  const auto name = std::string(url.substr(kPrefix.size()));
  if (name.empty() || name.find("..") != std::string::npos ||
      name.find('/') != std::string::npos) {
    v.error = "invalid hub package name";
    return v;
  }
  // 0 missing, 1 symlink, 2 directory, 3 other. Never follow a symlink.
  auto kind = [](const fs::path& p) -> int {
    std::error_code kec;
    if (fs::is_symlink(p, kec)) return 1;
    kec.clear();
    if (!fs::exists(p, kec) || kec) return 0;
    kec.clear();
    if (fs::is_directory(p, kec) && !kec) return 2;
    return 3;
  };
  const fs::path preferred = hub_store / "pkgs" / name;
  const fs::path legacy = hub_store / name;
  std::error_code ec;
  if (fs::is_symlink(hub_store / "pkgs", ec)) {
    v.error = "hub pkgs must not be a symlink";
    return v;
  }
  ec.clear();
  const int pk = kind(preferred);
  if (pk == 1) {
    v.error = "hub package must not be a symlink";
    return v;
  }
  if (pk == 3) {
    v.error = "hub package missing: " + preferred.string();
    return v;
  }
  fs::path dir;
  if (pk == 2) {
    dir = preferred;
  } else {
    const int lk = kind(legacy);
    if (lk == 1) {
      v.error = "hub package must not be a symlink";
      return v;
    }
    if (lk != 2) {
      v.error = "hub package missing: " + legacy.string();
      return v;
    }
    dir = legacy;
  }
  const auto base = fs::weakly_canonical(hub_store, ec);
  if (ec) {
    v.error = "hub_store canonical failed";
    return v;
  }
  const auto full = fs::weakly_canonical(dir, ec);
  if (ec) {
    v.error = "package path canonical failed";
    return v;
  }
  const auto b = base.string();
  const auto f = full.string();
  if (!(f == b || (f.size() > b.size() && f[b.size()] == '/' &&
                   f.compare(0, b.size(), b) == 0))) {
    v.error = "hub package escapes hub_store";
    return v;
  }
  *out_dir = full;
  v.ok = true;
  return v;
}

EnrollValidation VerifyPackageContentSha256(const fs::path& pkg_dir,
                                            std::string_view expect_sha256_hex) {
  EnrollValidation v;
  const auto sqfs = pkg_dir / "content.sqfs";
  std::error_code ec;
  if (!fs::is_regular_file(sqfs, ec)) {
    v.error = "content.sqfs missing in package";
    return v;
  }
  std::string actual;
  try {
    actual = plna::crypto::Sha256HexFile(sqfs.string());
  } catch (const std::exception& ex) {
    v.error = ex.what();
    return v;
  }
  if (!plna::crypto::SecureEqual(actual, std::string(expect_sha256_hex))) {
    v.error = "content.sqfs sha256 mismatch";
    return v;
  }
  v.ok = true;
  return v;
}

EnrollValidation MatchManifestIdentity(const fs::path& pkg_dir,
                                       std::string_view expect_id,
                                       std::string_view expect_version,
                                       std::string_view expect_publisher) {
  EnrollValidation v;
  const auto man = pkg_dir / "manifest.json";
  std::ifstream in(man);
  if (!in) {
    v.error = "manifest.json missing";
    return v;
  }
  try {
    const auto text = std::string((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
    auto m = plna::manifest::Parse(text);
    auto errs = plna::manifest::Validate(m);
    if (!errs.empty()) {
      v.error = "manifest invalid";
      return v;
    }
    if (m.package != expect_id) {
      v.error = "manifest package id mismatch";
      return v;
    }
    if (m.version != expect_version) {
      v.error = "manifest version mismatch";
      return v;
    }
    if (m.publisher != expect_publisher) {
      v.error = "manifest publisher mismatch";
      return v;
    }
  } catch (const std::exception& ex) {
    v.error = ex.what();
    return v;
  }
  v.ok = true;
  return v;
}

EnrollValidation ResolveEnrollApp(const nlohmann::json& app,
                                  const fs::path& hub_store,
                                  const fs::path& sysroot,
                                  EnrollAppResolved* out) {
  EnrollValidation v;
  if (!out) {
    v.error = "out required";
    return v;
  }
  EnrollAppResolved r;
  r.id = app.at("id").get<std::string>();
  r.version = app.at("version").get<std::string>();
  r.publisher = app.at("publisher").get<std::string>();
  r.expect_sha256 = app.at("sha256").get<std::string>();
  const auto url = app.at("url").get<std::string>();

  v = ResolveHubPackageUrl(url, hub_store, &r.pkg_dir);
  if (!v.ok) return v;
  v = VerifyPackageContentSha256(r.pkg_dir, r.expect_sha256);
  if (!v.ok) return v;
  v = MatchManifestIdentity(r.pkg_dir, r.id, r.version, r.publisher);
  if (!v.ok) return v;

  if (r.publisher.find("..") != std::string::npos ||
      r.publisher.find('/') != std::string::npos) {
    v.ok = false;
    v.error = "invalid publisher id";
    return v;
  }
  r.publisher_pub =
      sysroot / "plna" / "keys" / "publishers" / (r.publisher + ".pub");
  std::error_code ec;
  if (!fs::is_regular_file(r.publisher_pub, ec)) {
    v.ok = false;
    v.error = "publisher pubkey missing: " + r.publisher_pub.string();
    return v;
  }
  *out = std::move(r);
  v.ok = true;
  return v;
}

}
