// E2E (headless): Hub claim → mint recovery → owner PIN works →
// RecoverOwnerPin with code → old PIN denied, new PIN ok, recovery burned.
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
  std::string recovery;
  assert(plna::shell::CompleteHubClaim(root.string(), in, &err, &recovery));
  assert(recovery.size() >= 16);
  assert(plna::harden::OwnerPinConfigured(root.string()));
  assert(plna::harden::RecoverySecretConfigured(root.string()));
  assert(plna::harden::CheckOwnerPin(root.string(), "Secure9!").ok);

  // QR encodes the same secret the UI would show / F2 recovery accepts.
  auto qr = plna::shell::EncodeRecoveryQr(recovery);
  assert(qr.size >= 21);
  const auto payload = plna::shell::RecoveryQrPayload(recovery);
  assert(payload.find(recovery) != std::string::npos);

  // Simulate typed code with dashes (lock / Login recovery UI).
  std::string typed;
  for (size_t i = 0; i < recovery.size(); ++i) {
    if (i && (i % 4) == 0) typed.push_back('-');
    typed.push_back(recovery[i]);
  }
  std::string normalized;
  for (char c : typed) {
    if (c == '-' || c == ' ') continue;
    normalized.push_back(c);
  }
  assert(normalized == recovery);

  assert(plna::harden::RecoverOwnerPin(root.string(), normalized, "NewClub8!")
             .ok);
  assert(!plna::harden::CheckOwnerPin(root.string(), "Secure9!").ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NewClub8!").ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));
  // Second use of same code must fail closed.
  assert(!plna::harden::RecoverOwnerPin(root.string(), normalized, "Other9!")
              .ok);
  std::cout << "test_hub_recovery_e2e OK\n";
  return 0;
}
