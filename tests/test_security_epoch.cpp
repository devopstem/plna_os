#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>

#include "plna/harden/security_epoch.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int main() {
  plna::test::PrivateTmpDir tmp("plna-epoch");
  const fs::path root = tmp.path;
  fs::create_directories(root / "data" / "system");
  const auto now = Now();

  auto c0 = plna::harden::CheckPackageSecurityEpoch(root, "com.plna.demo.hello", 0);
  assert(c0.ok);

  auto r2 = plna::harden::RaisePackageSecurityEpoch(
      root, "com.plna.demo.hello", 2, now);
  assert(r2.ok && r2.watermark == 2);

  auto deny1 = plna::harden::CheckPackageSecurityEpoch(
      root, "com.plna.demo.hello", 1);
  assert(!deny1.ok);

  auto ok2 = plna::harden::CheckPackageSecurityEpoch(
      root, "com.plna.demo.hello", 2);
  assert(ok2.ok);

  auto r3 = plna::harden::RaisePackageSecurityEpoch(
      root, "com.plna.demo.hello", 3, now);
  assert(r3.ok && r3.watermark == 3);
  assert(plna::harden::GetPackageSecurityEpoch(root, "com.plna.demo.hello") == 3);

  // Other package independent.
  assert(plna::harden::CheckPackageSecurityEpoch(root, "com.plna.other", 0).ok);

  // Corrupt store must fail closed (not reset watermark to 0).
  {
    std::ofstream o(root / "data" / "system" / "security_epoch.json",
                    std::ios::trunc);
    o << "{not-json";
  }
  assert(!plna::harden::CheckPackageSecurityEpoch(root, "com.plna.demo.hello", 99)
              .ok);
  assert(!plna::harden::RaisePackageSecurityEpoch(
              root, "com.plna.demo.hello", 99, now)
              .ok);

  std::cout << "test_security_epoch ok\n";
  return 0;
}
