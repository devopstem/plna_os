#include <cassert>
#include <iostream>

#include "plna/harden/policy.hpp"
#include "plna/harden/selfcheck.hpp"
#include "plna/harden/tpm.hpp"

#include <filesystem>

int main() {
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.VOICE_RAW"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.KIOSK_EXIT"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.GPIO_CONTROL"));
  assert(!plna::harden::IsOemRestrictedPermission("plna.permission.NOTIFY"));

  auto err = plna::harden::CheckMintPermissions(
      {"plna.permission.NOTIFY", "plna.permission.VOICE_RAW"}, false);
  assert(!err.empty());
  err = plna::harden::CheckMintPermissions(
      {"plna.permission.NOTIFY", "plna.permission.VOICE_RAW"}, true);
  assert(err.empty());
  err = plna::harden::CheckMintPermissions({"plna.permission.CAMERA"}, false);
  assert(err.empty());

  auto report = plna::harden::RunSelfCheck("/tmp/plna-harden-missing-root");
  assert(!report.items.empty());

  const auto tpm_root = std::filesystem::temp_directory_path() / "plna-tpm-test";
  std::filesystem::create_directories(tpm_root / "security" / "attest");
  const auto st = plna::harden::ProbeTpm(tpm_root.string());
  assert(st.seal_supported);
  std::vector<std::uint8_t> secret = {'p', 'l', 'n', 'a'};
  std::string terr;
  assert(plna::harden::TpmSeal(tpm_root.string(), "demo", secret, terr));
  std::vector<std::uint8_t> out;
  assert(plna::harden::TpmUnseal(tpm_root.string(), "demo", out, terr));
  assert(out == secret);

  std::cout << "test_harden OK\n";
  return 0;
}
