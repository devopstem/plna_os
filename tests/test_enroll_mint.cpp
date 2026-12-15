#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_mint.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/hub_tls.hpp"

#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  plna::test::PrivateTmpDir tmpdir("plna-enroll-mint");
  const fs::path root = tmpdir.path;
  const fs::path key_dir = root / "data" / "hub" / "keys";
  fs::create_directories(key_dir);
  auto kp = plna::crypto::GenerateEd25519KeyPair();
  Require(kp.private_key.size() == 32, "seed size");
  {
    const auto seed = key_dir / "site-hub.seed";
    std::ofstream o(seed, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char*>(kp.private_key.data()), 32);
    Require(static_cast<bool>(o), "write seed");
    Require(::chmod(seed.c_str(), 0600) == 0, "seed mode");
    std::ofstream p(key_dir / "site-hub.pub", std::ios::binary | std::ios::trunc);
    p.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
    Require(static_cast<bool>(p), "write pub");
  }

  const auto now = Now();
  plna::catalog::EnrollMintRequest req;
  req.device_role = "club.room";
  req.site_id = "neon";
  req.scope = "vip-12";
  req.room_name = "VIP 12";
  req.ttl_sec = 300;
  req.hub_id = "neon-hub";
  req.hub_ipv4 = "192.168.1.10";
  req.hub_port = 8743;

  // Claim-time TLS pin path: EnsureHubTls + hub.tls.pin → mint embeds tls_pin_sha256.
  {
    const fs::path store = root / "data" / "hub-store";
    fs::create_directories(store);
    std::string terr;
    Require(plna::harden::EnsureHubTls(store, &terr), terr.c_str());
    std::string pin;
    Require(plna::harden::HubTlsPinSha256Hex(store, &pin, &terr), terr.c_str());
    fs::create_directories(root / "data" / "system");
    {
      std::ofstream o(root / "data" / "system" / "hub.tls.pin", std::ios::trunc);
      o << pin;
      Require(static_cast<bool>(o), "write hub.tls.pin");
    }
  }

  auto mint = plna::catalog::MintEnrollProfile(root, req, now);
  Require(mint.ok, mint.error.c_str());
  Require(mint.profile.contains("nonce"), "nonce present");
  Require(plna::catalog::EnrollNonceFormatOk(mint.profile["nonce"].get<std::string>()),
          "nonce format");
  Require(mint.profile.value("exp", 0) == now + 300, "ttl 300");
  Require(mint.profile.contains("hub"), "hub object");
  Require(mint.profile["hub"].value("port", 0) == 8743, "hub port 8743");
  Require(mint.profile["hub"].contains("tls_pin_sha256"), "tls pin in hub");
  Require(mint.profile["hub"]["tls_pin_sha256"].get<std::string>().size() == 64, "pin len");
  const auto ver = plna::catalog::VerifyEnrollSigned(mint.profile, kp.public_key, now);
  Require(ver.ok, ver.error.c_str());

  // ttl cap
  req.ttl_sec = 901;
  auto too_long = plna::catalog::MintEnrollProfile(root, req, now);
  Require(!too_long.ok, "ttl max");

  const auto nonce = mint.profile["nonce"].get<std::string>();
  const auto device_pub = plna::crypto::ToHex(kp.public_key);  // stand-in

  plna::catalog::EnrollConsumeRequest creq;
  creq.nonce = nonce;
  creq.device_pub_hex = device_pub;
  creq.scope = "vip-12";
  auto c1 = plna::catalog::ConsumeEnrollNonce(root, creq, now);
  Require(c1.ok, c1.error.c_str());
  auto c2 = plna::catalog::ConsumeEnrollNonce(root, creq, now);
  Require(c2.ok && c2.already, "idempotent same device");

  // Different device_pub → DENIED
  auto kp2 = plna::crypto::GenerateEd25519KeyPair();
  creq.device_pub_hex = plna::crypto::ToHex(kp2.public_key);
  auto c3 = plna::catalog::ConsumeEnrollNonce(root, creq, now);
  Require(!c3.ok, "reuse other device");

  // Fresh mint → expire path
  req.ttl_sec = 60;
  req.scope = "vip-13";
  auto mint2 = plna::catalog::MintEnrollProfile(root, req, now);
  Require(mint2.ok, mint2.error.c_str());
  plna::catalog::EnrollConsumeRequest cexp;
  cexp.nonce = mint2.profile["nonce"].get<std::string>();
  cexp.scope = "vip-13";
  auto expired = plna::catalog::ConsumeEnrollNonce(root, cexp, now + 120);
  Require(!expired.ok, "expired nonce");

  // Local lock
  const fs::path term = root / "term";
  fs::create_directories(term / "data" / "system");
  const auto lock_nonce = std::string(32, 'b');
  auto lr = plna::catalog::LockEnrollNonceLocal(term, lock_nonce);
  Require(lr.ok, lr.error.c_str());
  Require(plna::catalog::LockEnrollNonceLocal(term, lock_nonce).ok, "lock idempotent");
  Require(!plna::catalog::LockEnrollNonceLocal(term, std::string(32, 'c')).ok, "lock mismatch");

  // TOFU binding enforce
  plna::catalog::DeviceBinding bind;
  Require(plna::catalog::LoadDeviceBinding(root, "vip-12", &bind).ok, "load bind");
  Require(bind.present, "bind present");
  Require(plna::catalog::EnforceDeviceBinding(bind, device_pub).ok, "bind ok");
  Require(!plna::catalog::EnforceDeviceBinding(bind, plna::crypto::ToHex(kp2.public_key)).ok,
          "bind mismatch");

  // Revoke CRL
  plna::catalog::EnrollRevokeRequest rev;
  rev.device_pub_hex = device_pub;
  rev.scope = "vip-12";
  rev.reason = "stolen";
  auto rv = plna::catalog::RevokeDevice(root, rev, now);
  Require(rv.ok, rv.error.c_str());
  Require(plna::catalog::IsDeviceRevoked(root, device_pub), "revoked");
  Require(plna::catalog::RevokeDevice(root, rev, now).already, "revoke idempotent");

  const fs::path term2 = root / "term2";
  fs::create_directories(term2 / "data" / "system");
  {
    std::ofstream o(term2 / "data" / "system" / "device.pub", std::ios::binary);
    o.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
    std::ofstream e(term2 / "data" / "system" / "enroll.json");
    e << "{\"scope\":\"vip-12\"}\n";
  }
  auto wipe = plna::catalog::WipeIfDeviceRevoked(term2, root, now);
  Require(!wipe.ok && wipe.error.rfind("REVOKED:", 0) == 0, "wipe revoked");
  Require(!fs::exists(term2 / "data" / "system" / "enroll.json"), "enroll wiped");

  std::cout << "test_enroll_mint ok\n";
  return 0;
}
