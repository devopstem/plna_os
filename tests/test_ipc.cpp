#include <cassert>
#include <chrono>
#include <iostream>

#include "plna/ipc/capability.hpp"

int main() {
  const auto now =
      static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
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
  assert(plna::ipc::AudienceAllows("plna.service.notifd/v1", "plna.service.notifd/v1"));
  assert(!plna::ipc::AudienceAllows("plna.service.notifd/v1", "plna.service.datad/v1"));

  auto need = plna::ipc::RequiredPermission("plna.service.datad/v1", "exec");
  assert(need && *need == "plna.permission.DATA_WRITE");
  // DATA_READ must not be enough for exec — router uses RequiredPermission.
  assert(*need != "plna.permission.DATA_READ");

  // ADR-013 store broker: every method maps; unknown method denied.
  auto st = plna::ipc::RequiredPermission("plna.service.stored/v1", "status");
  assert(st && *st == "plna.permission.STORE_READ");
  auto cat = plna::ipc::RequiredPermission("plna.service.stored/v1", "catalog_list");
  assert(cat && *cat == "plna.permission.STORE_READ");
  auto ver = plna::ipc::RequiredPermission("plna.service.stored/v1", "verify_local");
  assert(ver && *ver == "plna.permission.STORE_READ");
  auto ing = plna::ipc::RequiredPermission("plna.service.stored/v1", "ingest_local");
  assert(ing && *ing == "plna.permission.STORE_WRITE");
  auto inst = plna::ipc::RequiredPermission("plna.service.stored/v1", "install");
  assert(inst && *inst == "plna.permission.STORE_WRITE");
  assert(!plna::ipc::RequiredPermission("plna.service.stored/v1", "drop_all"));
  auto em = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.mint");
  assert(em && *em == "plna.permission.ENROLL_MINT");
  auto ebump = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.bump_site_epoch");
  assert(ebump && *ebump == "plna.permission.ENROLL_MINT");
  auto esite = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.site_epoch");
  assert(esite && *esite == "plna.permission.ENROLL_MINT");
  auto erot = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.rotate_hub_keys");
  assert(erot && *erot == "plna.permission.ENROLL_MINT");
  auto erl = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.rooms_list");
  assert(erl && *erl == "plna.permission.ENROLL_MINT");
  auto eru = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.room_upsert");
  assert(eru && *eru == "plna.permission.ENROLL_MINT");
  auto erd = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.room_delete");
  assert(erd && *erd == "plna.permission.ENROLL_MINT");
  auto ecns = plna::ipc::RequiredPermission("plna.service.securityd/v1", "enroll.consume");
  assert(ecns && *ecns == "plna.permission.ENROLL_CONSUME");
  assert(!plna::ipc::RequiredPermission("plna.service.securityd/v1", "drop_all"));

  auto wf = plna::ipc::RequiredPermission("plna.service.netd/v1", "wifi_forget");
  assert(wf && *wf == "plna.permission.NETWORK");

  const auto gw = plna::ipc::MintBackendGateway("1", "com.x", "query", secret);
  assert(plna::ipc::VerifyBackendGateway("1", "com.x", "query", gw, secret));
  assert(!plna::ipc::VerifyBackendGateway("1", "com.x", "exec", gw, secret));

  std::cout << "test_ipc OK\n";
  return 0;
}
