// E2E (headless): Hub claim → mint 3-of-5 shares → RecoverOwnerPinFromShares
// → old PIN denied, new PIN ok, recovery burned.
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>

#include "hub_claim.hpp"
#include "recovery_qr.hpp"
#include "plna/harden/owner_pin.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  ::setenv("PLNA_ALLOW_EMPTY_HUB_SEED", "1", 1);
  plna::test::PrivateTmpDir tmpdir("plna-hub-rec-e2e");
  const fs::path root = tmpdir.path;
  fs::create_directories(root / "plna");
  fs::create_directories(root / "data" / "system");
  {
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
  }

  plna::shell::HubClaimInput in;
  in.lang = "ru";
  in.hub_name = "E2E Hub";
  in.owner_pin = "Secure9!";
  std::string err;
  std::vector<std::string> shares;
  assert(plna::shell::CompleteHubClaim(root.string(), in, &err, &shares));
  assert(shares.size() ==
         static_cast<size_t>(plna::harden::kRecoveryShareCount));
  assert(plna::harden::OwnerPinConfigured(root.string()));
  assert(plna::harden::RecoverySecretConfigured(root.string()));
  assert(plna::harden::CheckOwnerPin(root.string(), "Secure9!").ok);

  // QR encodes one share; typed display with dashes still parses.
  auto payload = plna::shell::RecoveryShareQrPayload(shares[2]);
  assert(payload.rfind("PLNA-RSHARE:1:", 0) == 0);
  auto qr = plna::shell::EncodeRecoveryQrPayload(payload);
  assert(qr.size >= 21);

  uint8_t idx = 0;
  std::string body;
  const auto shown =
      plna::harden::FormatRecoveryShareDisplay(3, shares[2].substr(1));
  assert(plna::harden::ParseRecoveryShare(shown, &idx, &body).ok);
  assert(idx == 3);

  // Need three distinct shares — with dashes/spaces OK.
  std::vector<std::string> typed = {
      shown,
      shares[0],
      std::string("2:") + shares[1].substr(1),
  };
  assert(plna::harden::RecoverOwnerPinFromShares(root.string(), typed,
                                                 "NewClub8!")
             .ok);
  assert(!plna::harden::CheckOwnerPin(root.string(), "Secure9!").ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NewClub8!").ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));
  // Second use of same shares must fail closed.
  assert(!plna::harden::RecoverOwnerPinFromShares(root.string(), typed,
                                                  "Other9!")
              .ok);
  std::cout << "test_hub_recovery_e2e OK\n";
  return 0;
}
