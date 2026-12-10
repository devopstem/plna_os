#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Byte-wise Shamir secret sharing over GF(2^8) (AES polynomial 0x11b).
// Fail closed. Threshold t of n; any t-1 shares reveal nothing about the secret.
namespace plna::harden {

struct ShamirShare {
  uint8_t index = 0;  // 1..n
  std::vector<uint8_t> y;
};

// Split secret into n shares; any `threshold` reconstruct. n in [2..16],
// threshold in [2..n]. Uses /dev/urandom for coefficients.
bool ShamirSplit(std::span<const uint8_t> secret,
                 int threshold,
                 int n,
                 std::vector<ShamirShare>* out,
                 std::string* error);

// Reconstruct secret from >= threshold distinct shares (same y length).
bool ShamirCombine(std::span<const ShamirShare> shares,
                   int threshold,
                   std::vector<uint8_t>* secret_out,
                   std::string* error);

}  // namespace plna::harden
