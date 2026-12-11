#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "plna/manifest/manifest.hpp"

namespace plna::manifest {

// Single signed-.plna gate (layout + Ed25519 + manifest + content hash).
// Fail closed. strict_layout: exactly the four package files, no symlinks/extras.
bool VerifySignedPackageDir(const std::filesystem::path& dir,
                            const std::vector<uint8_t>& publisher_pub32,
                            Manifest* out_manifest,
                            std::string* error,
                            bool strict_layout = true);

bool PackageLayoutOk(const std::filesystem::path& dir, std::string* error);
bool VerifyPackageSignatures(const std::filesystem::path& dir,
                             const std::vector<uint8_t>& publisher_pub32,
                             std::string* error);
bool ContentHashMatches(const std::filesystem::path& dir, const Manifest& m, std::string* error);

}  // namespace plna::manifest
