#include <cassert>
#include <filesystem>
#include <iostream>
#include <unistd.h>

#include "plna/harden/owner_pin.hpp"

namespace fs = std::filesystem;

int main() {
  const fs::path root =
      fs::temp_directory_path() / ("plna-pin-" + std::to_string(::getpid()));
  fs::remove_all(root);
  fs::create_directories(root / "data" / "system");

  assert(!plna::harden::OwnerPinConfigured(root.string()));
  assert(!plna::harden::SetOwnerPin(root.string(), "123456").ok);  // trivial
  assert(!plna::harden::SetOwnerPin(root.string(), "short").ok);
  auto set = plna::harden::SetOwnerPin(root.string(), "NeonClub7!");
  assert(set.ok);
  assert(plna::harden::OwnerPinConfigured(root.string()));
  assert(plna::harden::CheckOwnerPin(root.string(), "NeonClub7!").ok);
  assert(!plna::harden::CheckOwnerPin(root.string(), "WrongPin9!").ok);

  auto rec = plna::harden::SetRecoverySecret(
      root.string(), "recovery-secret-16chars-min");
  assert(rec.ok);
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

  fs::remove_all(root);
  std::cout << "test_owner_pin OK\n";
  return 0;
}
