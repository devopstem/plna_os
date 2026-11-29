#include <cassert>
#include <chrono>
#include <iostream>

#include "plna/ipc/capability.hpp"

int main() {
  const auto now = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());

  plna::ipc::CapabilityToken claims{
      .id = "t1",
      .package = "com.plna.demo.hello",
      .permissions = {"plna.permission.NOTIFY", "plna.permission.IOT_CONTROL"},
      .expires_unix = now + 60,
      .audience = "plna.service.notifd/v1",
  };

  const std::string secret = "test-secret";
  auto tok = plna::ipc::MintToken(claims, secret);

  plna::ipc::CapabilityToken out;
  assert(plna::ipc::VerifyToken(tok, secret, out));
  assert(out.package == claims.package);
  assert(plna::ipc::TokenAllows(out, "plna.permission.NOTIFY"));
  assert(!plna::ipc::TokenAllows(out, "plna.permission.CAMERA"));

  assert(!plna::ipc::VerifyToken(tok, "wrong", out));

  std::cout << "test_ipc OK\n";
  return 0;
}
