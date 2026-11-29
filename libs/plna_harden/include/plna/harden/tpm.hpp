#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace plna::harden {

enum class TpmMode {
  Absent,
  SoftwareStub,  // host scaffold / boards without TPM
  Hardware,      // /dev/tpmrm0 or /dev/tpm0 present (not driven yet)
};

struct TpmStatus {
  TpmMode mode = TpmMode::Absent;
  std::string detail;
  bool seal_supported = false;
};

TpmStatus ProbeTpm(const std::string& root);

// Seal opaque bytes into root/security/attest/<name>.seal (software stub).
// Hardware path will use TPM2_Seal later — same API.
bool TpmSeal(const std::string& root, const std::string& name,
             const std::vector<std::uint8_t>& plaintext, std::string& error);

bool TpmUnseal(const std::string& root, const std::string& name,
               std::vector<std::uint8_t>& plaintext, std::string& error);

std::string TpmModeName(TpmMode m);

}  // namespace plna::harden
