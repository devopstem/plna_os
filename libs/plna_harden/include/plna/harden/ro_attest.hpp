#pragma once

#include <string>
#include <string_view>

namespace plna::harden {

// Scaffold stand-in for dm-verity roots (ADR-009). Hashes critical RO paths
// under sysroot (plna/themes, plna/keys/publishers) into:
//   security/attest/ro_manifest.list
//   security/attest/ro_manifest.sha512
// NOT a TPM quote and NOT a substitute for real dm-verity on device images.

std::string ComputeRoManifestList(std::string_view root);

bool WriteRoManifest(std::string_view root, std::string& error);

// Recomputes the list and compares to the on-disk sha512 digest.
bool VerifyRoManifest(std::string_view root, std::string& detail);

// Minimal mount_policy.json checks (written by plna-init).
bool MountPolicyOk(std::string_view root, bool require_assets, std::string& detail);

}  // namespace plna::harden
