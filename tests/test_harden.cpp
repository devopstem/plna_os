#include <cassert>
#include <filesystem>
#include <iostream>

#include "plna/harden/hub_tls.hpp"
#include "plna/harden/policy.hpp"
#include "plna/harden/selfcheck.hpp"
#include "plna/harden/tpm.hpp"

namespace fs = std::filesystem;

int main() {
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.VOICE_RAW"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.KIOSK_EXIT"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.GPIO_CONTROL"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.STORE_WRITE"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.ENROLL_MINT"));
  assert(plna::harden::IsOemRestrictedPermission("plna.permission.ENROLL_CONSUME"));
  assert(!plna::harden::IsOemRestrictedPermission("plna.permission.STORE_READ"));
  assert(!plna::harden::IsOemRestrictedPermission("plna.permission.NOTIFY"));

  // STORE_WRITE / SYSTEM_UPDATE / ENROLL_MINT stay OEM-restricted. Spawn may
  // keep them only for com.plna.hub.dashboard (not ENROLL_CONSUME).
  assert(plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                "plna.permission.STORE_WRITE"));
  assert(plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                "plna.permission.SYSTEM_UPDATE"));
  assert(plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                "plna.permission.ENROLL_MINT"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.ENROLL_CONSUME"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.STORE_READ"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.VOICE_RAW"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.GPIO_CONTROL"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard",
                                                 "plna.permission.KIOSK_EXIT"));
  assert(
      !plna::harden::OemPermAllowedForPackage("com.plna.club.room", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.club.room",
                                                 "plna.permission.SYSTEM_UPDATE"));
  assert(
      !plna::harden::OemPermAllowedForPackage("com.plna.club.room", "plna.permission.ENROLL_MINT"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.shell", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard ",
                                                 "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage("", "plna.permission.STORE_WRITE"));
  assert(!plna::harden::OemPermAllowedForPackage("com.plna.hub.dashboard", ""));

  // Same predicate MintFromManifest and --token use: drop OEM unless allowed.
  auto spawn_keeps = [](const char* pkg, const char* perm) {
    if (!plna::harden::IsOemRestrictedPermission(perm))
      return true;
    return plna::harden::OemPermAllowedForPackage(pkg, perm);
  };
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.STORE_WRITE"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.SYSTEM_UPDATE"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.ENROLL_MINT"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.STORE_READ"));
  assert(spawn_keeps("com.plna.hub.dashboard", "plna.permission.NOTIFY"));
  assert(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.ENROLL_CONSUME"));
  assert(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.KIOSK_EXIT"));
  assert(!spawn_keeps("com.plna.hub.dashboard", "plna.permission.DATA_EXPORT"));
  assert(!spawn_keeps("com.plna.club.room", "plna.permission.STORE_WRITE"));
  assert(!spawn_keeps("com.plna.shell", "plna.permission.STORE_WRITE"));

  auto err = plna::harden::CheckMintPermissions(
      {"plna.permission.NOTIFY", "plna.permission.VOICE_RAW"}, false);
  assert(!err.empty());
  err = plna::harden::CheckMintPermissions({"plna.permission.NOTIFY", "plna.permission.VOICE_RAW"},
                                           true);
  assert(err.empty());
  err = plna::harden::CheckMintPermissions({"plna.permission.CAMERA"}, false);
  assert(err.empty());

  auto report = plna::harden::RunSelfCheck("/tmp/plna-harden-missing-root");
  assert(!report.items.empty());

  const auto tpm_root = std::filesystem::temp_directory_path() / "plna-tpm-test";
  std::filesystem::create_directories(tpm_root / "security" / "attest");
  const auto st = plna::harden::ProbeTpm(tpm_root.string());
  assert(st.seal_supported);
  // Without /dev/tpm* + working TSS, never claim HW-ROOT.
  if (!std::filesystem::exists("/dev/tpmrm0") && !std::filesystem::exists("/dev/tpm0")) {
    assert(st.trust_level == plna::harden::TrustLevel::NoHwRoot);
    assert(st.mode == plna::harden::TpmMode::SoftwareStub);
    assert(!st.hardware_seal);
    assert(plna::harden::TrustLevelName(st.trust_level) == "NO-HW-ROOT");
  } else if (!st.hardware_seal) {
    assert(st.trust_level == plna::harden::TrustLevel::Degraded);
    assert(plna::harden::TrustLevelName(st.trust_level) == "DEGRADED");
  } else {
    assert(st.trust_level == plna::harden::TrustLevel::HwRoot);
  }
  std::vector<std::uint8_t> secret = {'p', 'l', 'n', 'a'};
  std::string terr;
  assert(plna::harden::TpmSeal(tpm_root.string(), "demo", secret, terr));
  std::vector<std::uint8_t> out;
  assert(plna::harden::TpmUnseal(tpm_root.string(), "demo", out, terr));
  assert(out == secret);

  assert(plna::harden::PermissionRequiresPersistedEnroll("plna.permission.IOT_CONTROL"));
  assert(plna::harden::PermissionRequiresPersistedEnroll("plna.permission.SESSION_WRITE"));
  assert(!plna::harden::PermissionRequiresPersistedEnroll("plna.permission.NETWORK"));
  assert(!plna::harden::PermissionRequiresPersistedEnroll("plna.permission.CAMERA_SCAN"));

  {
    const fs::path store = fs::temp_directory_path() / "plna-hub-tls-test" / "hub-store";
    fs::remove_all(store.parent_path());
    fs::create_directories(store);
    std::string tls_err;
    assert(plna::harden::EnsureHubTls(store, &tls_err));
    assert(fs::is_regular_file(store / "tls" / "hub.crt"));
    assert(fs::is_regular_file(store / "tls" / "hub.key"));
    std::string pin1;
    assert(plna::harden::HubTlsPinSha256Hex(store, &pin1, &tls_err));
    assert(pin1.size() == 64);
    assert(plna::harden::EnsureHubTls(store, &tls_err));  // no rotate
    std::string pin2;
    assert(plna::harden::HubTlsPinSha256Hex(store, &pin2, &tls_err));
    assert(pin1 == pin2);
    fs::remove_all(store.parent_path());
  }

  std::cout << "test_harden OK\n";
  return 0;
}
