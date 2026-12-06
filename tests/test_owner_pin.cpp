#include <cassert>
#include <filesystem>
#include <iostream>
#include <unistd.h>

#include "plna/harden/owner_pin.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  plna::test::PrivateTmpDir tmpdir("plna-pin");
  const fs::path root = tmpdir.path;
  fs::create_directories(root / "data" / "system");

  assert(!plna::harden::OwnerPinConfigured(root.string()));
  assert(!plna::harden::SetOwnerPin(root.string(), "123456").ok);  // trivial
  assert(!plna::harden::SetOwnerPin(root.string(), "short").ok);
  auto set = plna::harden::SetOwnerPin(root.string(), "NeonClub7!");
  assert(set.ok);
  assert(plna::harden::OwnerPinConfigured(root.string()));
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub7!").ok);
  assert(!plna::harden::CheckOwnerPin(root.string(), "WrongPin9!").ok);

  // Settings-style change: wrong current stays; correct current + new works.
  assert(!plna::harden::CheckOwnerPin(root.string(), "WrongCur1!").ok);
  assert(plna::harden::SetOwnerPin(root.string(), "NeonClub8!").ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub8!").ok);
  assert(!plna::harden::CheckOwnerPin(root.string(), "NeonClub7!").ok);
  assert(plna::harden::SetOwnerPin(root.string(), "NeonClub7!").ok);

  auto rec = plna::harden::SetRecoverySecret(
      root.string(), "recovery-secret-16chars-min");
  assert(rec.ok);
  assert(plna::harden::RecoverySecretConfigured(root.string()));
  assert(plna::harden::CheckRecoverySecret(root.string(),
                                           "recovery-secret-16chars-min")
             .ok);
  assert(!plna::harden::CheckRecoverySecret(root.string(), "nope").ok);

  // Bad new PIN must not consume recovery or wipe owner.
  assert(!plna::harden::RecoverOwnerPin(root.string(),
                                        "recovery-secret-16chars-min", "123456")
              .ok);
  assert(plna::harden::OwnerPinConfigured(root.string()));
  assert(plna::harden::CheckRecoverySecret(root.string(),
                                           "recovery-secret-16chars-min")
             .ok);

  assert(plna::harden::RecoverOwnerPin(root.string(),
                                       "recovery-secret-16chars-min",
                                       "NeonClub9!")
             .ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub9!").ok);
  assert(!plna::harden::CheckRecoverySecret(root.string(),
                                            "recovery-secret-16chars-min")
              .ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));

  // Mint: independent random, not derived from PIN.
  std::string minted;
  assert(plna::harden::MintRecoverySecret(root.string(), &minted).ok);
  assert(minted.size() >= 16);
  assert(plna::harden::RecoverySecretConfigured(root.string()));
  assert(plna::harden::CheckRecoverySecret(root.string(), minted).ok);
  assert(plna::harden::RecoverOwnerPin(root.string(), minted, "NeonClub1!")
             .ok);
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub1!").ok);
  assert(!plna::harden::RecoverySecretConfigured(root.string()));
  std::cout << "test_owner_pin OK\n";
  return 0;
}
