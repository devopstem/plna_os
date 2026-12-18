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
#include "plna/harden/owner_pin.hpp"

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
  // Recovery attest pub required before mint (lost-Hub Step 2 readiness).
  std::vector<std::string> early_shares;
  Require(plna::harden::MintRecoveryShares(root.string(), &early_shares).ok, "mint recovery early");
  Require(fs::is_regular_file(root / "data" / "hub" / "keys" / "recovery.pub"), "recovery.pub");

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
  Require(mint.profile.contains("hub_recovery_pub"), "hub_recovery_pub");
  Require(mint.profile["hub_recovery_pub"].get<std::string>().size() == 64, "recovery pub hex");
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

  // Site enroll epoch (lost-Hub Step 1): mint embeds; bump invalidates stale watermark.
  Require(mint.profile.contains("site_enroll_epoch"), "mint embeds site_enroll_epoch");
  Require(mint.profile["site_enroll_epoch"].get<std::int64_t>() >= 1, "epoch >= 1");
  Require(plna::catalog::LoadHubSiteEnrollEpoch(root) >= 1, "hub epoch file");
  {
    const fs::path term3 = root / "term3";
    fs::create_directories(term3 / "data" / "system");
    Require(plna::catalog::RaiseTerminalSiteEnrollEpoch(term3, 1), "raise wm 1");
    Require(!plna::catalog::RaiseTerminalSiteEnrollEpoch(term3, 0), "refuse zero");
    nlohmann::json stale = mint.profile;
    stale["site_enroll_epoch"] = 1;
    // Watermark still 1 → ok
    Require(plna::catalog::CheckSiteEnrollEpoch(term3, stale).ok, "epoch==wm ok");
    auto bump = plna::catalog::BumpHubSiteEnrollEpoch(root, now);
    Require(bump.ok && bump.epoch >= 2, bump.error.c_str());
    Require(plna::catalog::RaiseTerminalSiteEnrollEpoch(term3, bump.epoch), "raise wm bump");
    Require(!plna::catalog::CheckSiteEnrollEpoch(term3, stale).ok, "stale denied after bump");
    nlohmann::json fresh = mint.profile;
    fresh["site_enroll_epoch"] = bump.epoch;
    Require(plna::catalog::CheckSiteEnrollEpoch(term3, fresh).ok, "fresh epoch ok");
    Require(!plna::catalog::RaiseTerminalSiteEnrollEpoch(term3, bump.epoch - 1),
            "refuse watermark decrease");
    // Delete signed Hub file must recreate at floor — never reset to 1.
    fs::remove(root / "data" / "hub" / "site_enroll_epoch.json");
    const auto re = plna::catalog::EnsureHubSiteEnrollEpoch(root, now);
    Require(re == bump.epoch, "recreate at floor not 1");

    // Step 1b: LAN apply raises watermark under enroll.hub.pub (no mint re-apply).
    {
      std::ofstream pub(term3 / "data" / "system" / "enroll.hub.pub",
                        std::ios::binary | std::ios::trunc);
      pub.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
      Require(static_cast<bool>(pub), "write enroll.hub.pub");
    }
    nlohmann::json signed_epoch;
    {
      std::ifstream in(root / "data" / "hub" / "site_enroll_epoch.json");
      in >> signed_epoch;
    }
    auto lan = plna::catalog::ApplyLanSiteEnrollEpoch(term3, signed_epoch);
    Require(lan.ok, lan.error.c_str());
    Require(plna::catalog::LoadTerminalSiteEnrollEpoch(term3) == bump.epoch,
            "lan raised watermark");
    // Tampered epoch / bad sig → DENIED; watermark unchanged.
    nlohmann::json poison = signed_epoch;
    poison["epoch"] = bump.epoch + 99;
    auto bad = plna::catalog::ApplyLanSiteEnrollEpoch(term3, poison);
    Require(!bad.ok, "poison epoch denied");
    Require(plna::catalog::LoadTerminalSiteEnrollEpoch(term3) == bump.epoch,
            "wm unchanged after poison");
    // Missing enroll.hub.pub → DENIED (fail closed).
    const fs::path term4 = root / "term4";
    fs::create_directories(term4 / "data" / "system");
    Require(!plna::catalog::ApplyLanSiteEnrollEpoch(term4, signed_epoch).ok, "no hub pub denied");
  }

  // Lost-Hub Step 2: recovery-gated hub key rotation + LAN pub swap (format 2).
  {
    // Reuse early_shares from claim-time mint (same recovery.pub).
    Require(early_shares.size() == 5, "5 shares");
    std::vector<uint8_t> recovery_pub;
    Require(plna::harden::LoadRecoveryAttestPub(root.string(), &recovery_pub), "load recovery.pub");
    const std::vector<uint8_t> old_pub = kp.public_key;
    const auto old_epoch = plna::catalog::LoadHubSiteEnrollEpoch(root);
    Require(old_epoch >= 1, "epoch before rotate");

    auto bad = plna::catalog::RotateHubSiteKeys(root, {early_shares[0], early_shares[1]}, now);
    Require(!bad.ok, "2 shares denied");
    Require(plna::catalog::LoadHubSiteEnrollEpoch(root) == old_epoch, "epoch unchanged");

    auto rot = plna::catalog::RotateHubSiteKeys(
        root, {early_shares[0], early_shares[1], early_shares[2]}, now);
    Require(rot.ok, rot.error.c_str());
    Require(rot.epoch > old_epoch, "epoch bumped");
    Require(rot.new_hub_pub_hex.size() == 64, "new pub hex");
    Require(rot.new_hub_pub_hex != plna::crypto::ToHex(old_pub), "pub changed");
    Require(fs::is_regular_file(root / "data" / "hub" / "hub_key_rotate.json"), "rotate announce");
    Require(plna::harden::RecoverySecretConfigured(root.string()), "recovery not burned");

    nlohmann::json announce;
    {
      std::ifstream in(root / "data" / "hub" / "hub_key_rotate.json");
      in >> announce;
    }
    Require(announce.value("plna_hub_rotate_format", 0) == 2, "format 2");
    Require(announce.contains("recovery_sig"), "recovery_sig present");
    Require(plna::catalog::VerifyHubRotateDocument(announce, old_pub, recovery_pub),
            "hub+recovery sign announce");
    // Seed-only forge: drop recovery_sig → DENIED.
    nlohmann::json forge = announce;
    forge.erase("recovery_sig");
    Require(!plna::catalog::VerifyHubRotateDocument(forge, old_pub, recovery_pub),
            "seed-only forge denied");

    const fs::path term5 = root / "term5";
    fs::create_directories(term5 / "data" / "system");
    {
      std::ofstream pub(term5 / "data" / "system" / "enroll.hub.pub",
                        std::ios::binary | std::ios::trunc);
      pub.write(reinterpret_cast<const char*>(old_pub.data()), 32);
      std::ofstream rpub(term5 / "data" / "system" / "enroll.recovery.pub",
                         std::ios::binary | std::ios::trunc);
      rpub.write(reinterpret_cast<const char*>(recovery_pub.data()), 32);
    }
    Require(plna::catalog::RaiseTerminalSiteEnrollEpoch(term5, 1), "term5 wm");
    auto lan = plna::catalog::ApplyLanHubKeyRotate(term5, announce);
    Require(lan.ok, lan.error.c_str());
    Require(plna::catalog::LoadTerminalSiteEnrollEpoch(term5) == rot.epoch, "wm after rotate");
    {
      std::ifstream pin(term5 / "data" / "system" / "enroll.hub.pub", std::ios::binary);
      std::vector<uint8_t> got(32);
      pin.read(reinterpret_cast<char*>(got.data()), 32);
      Require(plna::crypto::ToHex(got) == rot.new_hub_pub_hex, "terminal pub swapped");
    }
    Require(plna::catalog::ApplyLanHubKeyRotate(term5, announce).ok, "idempotent rotate");
    // Missing enroll.recovery.pub → DENIED.
    const fs::path term6 = root / "term6";
    fs::create_directories(term6 / "data" / "system");
    {
      std::ofstream pub(term6 / "data" / "system" / "enroll.hub.pub",
                        std::ios::binary | std::ios::trunc);
      pub.write(reinterpret_cast<const char*>(old_pub.data()), 32);
    }
    Require(plna::catalog::RaiseTerminalSiteEnrollEpoch(term6, 1), "term6 wm");
    Require(!plna::catalog::ApplyLanHubKeyRotate(term6, announce).ok, "no recovery.pub denied");
  }

  // Hub rooms catalog (beyond presets MVP).
  {
    auto empty = plna::catalog::ListHubRooms(root);
    Require(empty.ok && empty.rooms.empty(), "rooms empty");
    auto up = plna::catalog::UpsertHubRoom(root, "vip-12", "VIP 12", "club.room", now);
    Require(up.ok && up.rooms.size() == 1, up.error.c_str());
    Require(up.rooms[0].scope == "vip-12", "scope");
    Require(!plna::catalog::UpsertHubRoom(root, "../x", "Bad", "club.room", now).ok, "bad scope");
    Require(!plna::catalog::UpsertHubRoom(root, "vip-12", "VIP", "site.hub", now).ok,
            "hub role denied");
    auto up2 = plna::catalog::UpsertHubRoom(root, "sco-03", "SCO 03", "retail.self_checkout", now);
    Require(up2.ok && up2.rooms.size() == 2, up2.error.c_str());
    auto listed = plna::catalog::ListHubRooms(root);
    Require(listed.ok && listed.rooms.size() == 2, "list 2");
    auto del = plna::catalog::DeleteHubRoom(root, "vip-12");
    Require(del.ok && del.rooms.size() == 1 && del.rooms[0].scope == "sco-03", del.error.c_str());
    Require(fs::is_regular_file(root / "data" / "hub" / "rooms.json"), "rooms.json persists");
  }

  std::cout << "test_enroll_mint ok\n";
  return 0;
}
