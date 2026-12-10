#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace plna::harden {

enum class TpmMode {
  Absent,        // no usable seal path (should not appear after Probe)
  SoftwareStub,  // no /dev/tpm* — AES-GCM stub key on disk (demo only)
  Degraded,      // /dev/tpm* present but tpm2-tss seal unavailable/failed
  Hardware,      // real TPM2 seal/unseal via tpm2-tss
};

// Operator-facing trust label (never claim HW when stub).
enum class TrustLevel {
  NoHwRoot,  // NO-HW-ROOT
  Degraded,  // DEGRADED
  HwRoot,    // HW-ROOT
};

struct TpmStatus {
  TpmMode mode = TpmMode::SoftwareStub;
  TrustLevel trust_level = TrustLevel::NoHwRoot;
  std::string detail;
  bool seal_supported = false;  // API can seal (stub or HW)
  bool hardware_seal = false;   // true only when seal uses TPM2
  bool tss_linked = false;      // build had PLNA_HAVE_TPM2_TSS
};

TpmStatus ProbeTpm(const std::string& root);

// Seal opaque bytes into root/security/attest/<name>.seal
// HW path uses TPM2 when available; otherwise software stub (trust_level reflects that).
bool TpmSeal(const std::string& root,
             const std::string& name,
             const std::vector<std::uint8_t>& plaintext,
             std::string& error);

bool TpmUnseal(const std::string& root,
               const std::string& name,
               std::vector<std::uint8_t>& plaintext,
               std::string& error);

std::string TpmModeName(TpmMode m);
std::string TrustLevelName(TrustLevel t);
TrustLevel TrustLevelFromMode(TpmMode m);

// Convenience: ProbeTpm(root).trust_level label for status JSON.
std::string ProbeTrustLevelName(const std::string& root);

}  // namespace plna::harden
