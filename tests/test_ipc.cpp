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

  assert(plna::ipc::AudienceAllows("plna.service.*", "plna.service.notifd/v1"));
  assert(plna::ipc::AudienceAllows("plna.service.notifd/v1",
                                   "plna.service.notifd/v1"));
  assert(!plna::ipc::AudienceAllows("plna.service.notifd/v1",
                                    "plna.service.datad/v1"));

  auto need = plna::ipc::RequiredPermission("plna.service.datad/v1", "exec");
  assert(need && *need == "plna.permission.DATA_WRITE");
  // DATA_READ must not be enough for exec — router uses RequiredPermission.
  assert(*need != "plna.permission.DATA_READ");

  const auto gw = plna::ipc::MintBackendGateway("1", "com.x", "query", secret);
  assert(plna::ipc::VerifyBackendGateway("1", "com.x", "query", gw, secret));
  assert(!plna::ipc::VerifyBackendGateway("1", "com.x", "exec", gw, secret));

  std::cout << "test_ipc OK\n";
  return 0;
}
