#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "plna/harden/owner_pin.hpp"

namespace plna::shell {

// Legacy single-secret QR (tests / debug). Product path uses share QR.
inline std::string RecoveryQrPayload(std::string_view secret) {
  return std::string("PLNA-RECOVERY:1:") + std::string(secret);
}

// Shamir share QR. `encoded_share` is normalized "<index><base32 body>".
inline std::string RecoveryShareQrPayload(std::string_view encoded_share) {
  if (encoded_share.size() < 2)
    return {};
  const char idx = encoded_share[0];
  if (idx < '1' || idx > '5')
    return {};
  std::string out = "PLNA-RSHARE:1:";
  out.push_back(idx);
  out += "/";
  out.push_back(static_cast<char>('0' + plna::harden::kRecoveryShareCount));
  out += ":";
  out.append(encoded_share.substr(1));
  return out;
}

struct RecoveryQrMatrix {
  int size = 0;                  // modules per side
  std::vector<uint8_t> modules;  // row-major, 1 = dark
};

// ECC medium. Empty matrix on encode failure.
RecoveryQrMatrix EncodeRecoveryQr(std::string_view secret);

// Encode an already-built QR payload string (share or legacy).
RecoveryQrMatrix EncodeRecoveryQrPayload(std::string_view payload);

}  // namespace plna::shell
