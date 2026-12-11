#include "plna/manifest/package_verify.hpp"

#include <fstream>

#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"

namespace plna::manifest {
namespace fs = std::filesystem;

bool PackageLayoutOk(const fs::path& dir, std::string* error) {
  std::error_code ec;
  if (fs::is_symlink(dir, ec) || !fs::is_directory(dir)) {
    if (error)
      *error = "DENIED: .plna must be a directory";
    return false;
  }
  static constexpr const char* kFiles[] = {
      "manifest.json", "manifest.json.sig", "content.sqfs", "content.sqfs.sig"};
  bool seen[4] = {};
  int n = 0;
  ec.clear();
  for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    const fs::path p = it->path();
    std::error_code sec;
    if (fs::is_symlink(p, sec)) {
      if (error)
        *error = "DENIED: symlink inside .plna";
      return false;
    }
    if (!fs::is_regular_file(p)) {
      if (error)
        *error = "DENIED: .plna layout";
      return false;
    }
    const auto fname = p.filename().string();
    bool known = false;
    for (int i = 0; i < 4; ++i) {
      if (fname == kFiles[i]) {
        seen[i] = true;
        known = true;
        break;
      }
    }
    if (!known) {
      if (error)
        *error = "DENIED: unexpected file in .plna";
      return false;
    }
    ++n;
  }
  if (ec || n != 4) {
    if (error)
      *error = "DENIED: .plna layout";
    return false;
  }
  for (bool s : seen) {
    if (!s) {
      if (error)
        *error = "DENIED: .plna layout";
      return false;
    }
  }
  return true;
}

bool VerifyPackageSignatures(const fs::path& dir,
                             const std::vector<uint8_t>& publisher_pub32,
                             std::string* error) {
  if (publisher_pub32.size() != 32) {
    if (error)
      *error = "DENIED: publisher pubkey";
    return false;
  }
  try {
    if (!plna::crypto::VerifyFileDetached((dir / "manifest.json").string(),
                                          (dir / "manifest.json.sig").string(),
                                          publisher_pub32)) {
      if (error)
        *error = "DENIED: manifest signature";
      return false;
    }
    if (!plna::crypto::VerifyFileDetached((dir / "content.sqfs").string(),
                                          (dir / "content.sqfs.sig").string(),
                                          publisher_pub32)) {
      if (error)
        *error = "DENIED: content signature";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: package signature";
    return false;
  }
  return true;
}

bool ContentHashMatches(const fs::path& dir, const Manifest& m, std::string* error) {
  try {
    const auto actual = plna::crypto::Sha512HexFile((dir / "content.sqfs").string());
    if (!plna::crypto::SecureEqual(actual, ContentHashHex(m))) {
      if (error)
        *error = "DENIED: content hash";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: content hash";
    return false;
  }
  return true;
}

bool VerifySignedPackageDir(const fs::path& dir,
                            const std::vector<uint8_t>& publisher_pub32,
                            Manifest* out_manifest,
                            std::string* error,
                            bool strict_layout) {
  if (strict_layout) {
    if (!PackageLayoutOk(dir, error))
      return false;
  } else {
    for (const char* f :
         {"manifest.json", "manifest.json.sig", "content.sqfs", "content.sqfs.sig"}) {
      std::error_code ec;
      const fs::path p = dir / f;
      if (fs::is_symlink(p, ec) || !fs::is_regular_file(p)) {
        if (error)
          *error = std::string("DENIED: missing ") + f;
        return false;
      }
    }
  }
  if (!VerifyPackageSignatures(dir, publisher_pub32, error))
    return false;

  Manifest m;
  try {
    std::ifstream in(dir / "manifest.json");
    if (!in) {
      if (error)
        *error = "DENIED: manifest parse";
      return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), {});
    m = Parse(text);
  } catch (...) {
    if (error)
      *error = "DENIED: manifest parse";
    return false;
  }
  if (!Validate(m).empty()) {
    if (error)
      *error = "DENIED: manifest invalid";
    return false;
  }
  if (!ContentHashMatches(dir, m, error))
    return false;
  if (out_manifest)
    *out_manifest = std::move(m);
  return true;
}

}  // namespace plna::manifest
