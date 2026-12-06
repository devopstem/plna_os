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
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.STORE_WRITE"));
  assert(!plna::harden::IsOemRestrictedPermission("plna.permission.STORE_READ"));
  assert(!plna::harden::IsOemRestrictedPermission("plna.permission.NOTIFY"));

  // STORE_WRITE / SYSTEM_UPDATE stay OEM-restricted. Spawn may keep them
  // only for com.plna.hub.dashboard.
  assert(plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.STORE_WRITE"));
  assert(plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.SYSTEM_UPDATE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.STORE_READ"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.VOICE_RAW"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.GPIO_CONTROL"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", "plna.permission.KIOSK_EXIT"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.club.room", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.club.room", "plna.permission.SYSTEM_UPDATE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.shell", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard ", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage(
      "com.plna.hub.dashboard", ""));

  // Same predicate MintFromManifest and --token use: drop OEM unless allowed.
  auto spawn_keeps = [](const char* pkg, const char* perm) {
    if (!plna::harden::IsOemRestrictedPermission(perm)) return true;
    return plna::harden::OemPermAllowedForPackage(pkg, perm);
  };
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.STORE_WRITE"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.SYSTEM_UPDATE"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.STORE_READ"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.NOTIFY"));
  assert(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.KIOSK_EXIT"));
  assert(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.DATA_EXPORT"));
  assert(!spawn_keeps("com.plna.club.room", "plna.permission.STORE_WRITE"));
  assert(!spawn_keeps("com.plna.shell", "plna.permission.STORE_WRITE"));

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
