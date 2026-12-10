#include <cassert>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include "plna/harden/owner_pin.hpp"
#include "plna/harden/shamir.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  // Round-trip split/combine.
  const std::vector<uint8_t> secret = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                       11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
  std::vector<plna::harden::ShamirShare> parts;
  std::string err;
  assert(plna::harden::ShamirSplit(secret, 3, 5, &parts, &err));
  assert(parts.size() == 5);

  // Any 3 of 5 reconstruct.
  for (size_t a = 0; a < 5; ++a) {
    for (size_t b = a + 1; b < 5; ++b) {
      for (size_t c = b + 1; c < 5; ++c) {
        std::vector<plna::harden::ShamirShare> take = {parts[a], parts[b],
                                                       parts[c]};
        std::vector<uint8_t> out;
        assert(plna::harden::ShamirCombine(take, 3, &out, &err));
        assert(out == secret);
      }
    }
  }

  // Two shares must fail.
  {
    std::vector<plna::harden::ShamirShare> take = {parts[0], parts[1]};
    std::vector<uint8_t> out;
    assert(!plna::harden::ShamirCombine(take, 3, &out, &err));
  }

  // Product mint + strict recover.
  plna::test::PrivateTmpDir tmpdir("plna-shamir");
  const fs::path root = tmpdir.path;
  fs::create_directories(root / "data" / "system");
  assert(plna::harden::SetOwnerPin(root.string(), "NeonClub7!").ok);

  std::vector<std::string> shares;
  assert(plna::harden::MintRecoveryShares(root.string(), &shares).ok);
  assert(shares.size() == 5);

  // Single share alone must not recover.
  assert(!plna::harden::RecoverOwnerPinFromShares(
              root.string(), {shares[0], shares[0], shares[1]}, "NeonClub8!")
              .ok);

  // Wrong third share fails closed; recovery stays.
  {
    std::string junk = shares[2];
    if (!junk.empty()) junk.back() = (junk.back() == 'A') ? 'B' : 'A';
    assert(!plna::harden::RecoverOwnerPinFromShares(
                root.string(), {shares[0], shares[1], junk}, "NeonClub8!")
                .ok);
    assert(plna::harden::RecoverySecretConfigured(root.string()));
    assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub7!").ok);
  }

  // Display/QR-ish formatting still parses.
  {
    uint8_t idx = 0;
    std::string body;
    const auto disp =
        plna::harden::FormatRecoveryShareDisplay(1, shares[0].substr(1));
    assert(plna::harden::ParseRecoveryShare(disp, &idx, &body).ok);
    assert(idx == 1);
  }
  // Full QR payload must keep index (not strip i/5 into bare body).
  {
    uint8_t idx = 0;
    std::string body;
    const std::string qr = std::string("PLNA-RSHARE:1:3/5:") + shares[2].substr(1);
    assert(plna::harden::ParseRecoveryShare(qr, &idx, &body).ok);
    assert(idx == 3);
    assert(body == shares[2].substr(1));
    // Extra symbol must fail closed (strict base32 length).
    assert(!plna::harden::ParseRecoveryShare(qr + "A", &idx, &body).ok);
  }

  // Strict 3-of-5 success + burn.
  assert(plna::harden::RecoverOwnerPinFromShares(
             root.string(), {shares[4], shares[1], shares[0]}, "NeonClub9!")
             .ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub9!").ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));
  assert(!plna::harden::RecoverOwnerPinFromShares(
              root.string(), {shares[4], shares[1], shares[0]}, "Other9!")
              .ok);

  std::cout << "test_shamir OK\n";
  return 0;
}
