#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>

#include "plna/harden/owner_pin.hpp"

#include "hub_claim.hpp"
#include "recovery_qr.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  ::setenv("PLNA_ALLOW_EMPTY_HUB_SEED", "1", 1);
  const auto legacy = plna::shell::RecoveryQrPayload("ABCDEFGHIJKLMNOPQRSTUV");
  assert(legacy.rfind("PLNA-RECOVERY:1:", 0) == 0);

  auto qr = plna::shell::EncodeRecoveryQr("ABCDEFGHIJKLMNOPQRSTUVWX234567");
  assert(qr.size >= 21);
  assert(static_cast<int>(qr.modules.size()) == qr.size * qr.size);
  int dark = 0;
  for (auto m : qr.modules)
    dark += m ? 1 : 0;
  assert(dark > 20);

  // Claim → mint shares → share QR → recover with 3 shares.
  plna::test::PrivateTmpDir tmpdir("plna-rec-qr");
  const fs::path root = tmpdir.path;
  fs::create_directories(root / "plna");
  fs::create_directories(root / "data" / "system");
  {
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
  }
  plna::shell::HubClaimInput in;
  in.lang = "en";
  in.hub_name = "QR Club";
  in.owner_pin = "Secure9!";
  std::string err;
  std::vector<std::string> shares;
  assert(plna::shell::CompleteHubClaim(root.string(), in, &err, &shares));
  assert(shares.size() == 5);
  auto payload = plna::shell::RecoveryShareQrPayload(shares[0]);
  assert(payload.find("PLNA-RSHARE:1:1/5:") == 0);
  auto q2 = plna::shell::EncodeRecoveryQrPayload(payload);
  assert(q2.size >= 21);
  assert(plna::harden::RecoverOwnerPinFromShares(
             root.string(), {shares[0], shares[2], shares[4]}, "Secure8!")
             .ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "Secure8!").ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));
  std::cout << "test_recovery_qr OK\n";
  return 0;
}
