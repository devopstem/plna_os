#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace plna::shell {

// Payload for recovery QR (typed code remains authoritative backup).
inline std::string RecoveryQrPayload(std::string_view secret) {
  return std::string("PLNA-RECOVERY:1:") + std::string(secret);
}

struct RecoveryQrMatrix {
  int size = 0;                 // modules per side
  std::vector<uint8_t> modules; // row-major, 1 = dark
};

// ECC medium. Empty matrix on encode failure.
RecoveryQrMatrix EncodeRecoveryQr(std::string_view secret);

}  // namespace plna::shell
