#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/catalog/intents.hpp"
#include "plna/crypto/ed25519.hpp"
#include "test_tmpdir.hpp"

int main() {
  assert(plna::catalog::DeviceRoleKnown("club.room"));
  assert(!plna::catalog::DeviceRoleKnown("evil.root"));

  auto draft = plna::catalog::MakeEnrollDraft(
      "club.room", "neon-arena", "vip-12", "VIP №12", 2'000'000'000);
  draft["nonce"] = std::string(32, 'a');
  auto ok = plna::catalog::ValidateEnrollProfile(draft);
  assert(ok.ok);
  {
    auto missing = draft;
    missing.erase("nonce");
    assert(!plna::catalog::ValidateEnrollProfile(missing).ok);
  }

  draft["apps"].push_back({
      {"id", "com.plna.club.room"},
      {"version", "1.0.0"},
      {"url", "plna://hub/pkgs/com.plna.club.room-1.0.0.plna"},
      {"sha256", std::string(64, 'a')},
      {"publisher", "neon-arena"},
  });
  ok = plna::catalog::ValidateEnrollProfile(draft);
  assert(ok.ok);

  auto bad_url = draft;
  bad_url["apps"][0]["url"] = "http://evil.example/x.plna";
  assert(!plna::catalog::ValidateEnrollProfile(bad_url).ok);

  auto bad_role = draft;
  bad_role["device_role"] = "not.a.real.role";
  assert(!plna::catalog::ValidateEnrollProfile(bad_role).ok);

  auto expired = plna::catalog::VerifyEnrollExpiry(draft, 2'000'000'001);
  assert(!expired.ok);

  auto live = plna::catalog::VerifyEnrollExpiry(draft, 1'900'000'000);
  assert(live.ok);

  assert(plna::catalog::IntentAllowed("plna.intent.club.light.set"));
  assert(!plna::catalog::IntentAllowed("plna.intent.made.up"));
  assert(!plna::catalog::IntentAllowed("plna.intent.shell.root"));
  auto cmd = plna::catalog::IntentToCommand("plna.intent.club.light.set");
  assert(cmd && *cmd == "plna.cmd.iot.light.set");

  {
    plna::catalog::EnrollBind bind;
    bind.present = true;
    bind.scope = "vip-12";
    bind.exp = 2'000'000'000;
    std::string eff;
    assert(plna::catalog::EnforceEnrollScope(bind, "", 1'900'000'000, &eff).ok);
    assert(eff == "vip-12");
    assert(!plna::catalog::EnforceEnrollScope(bind, "other", 1'900'000'000, &eff)
                .ok);
    assert(!plna::catalog::EnforceEnrollScope(bind, "", 2'000'000'001, &eff).ok);

    assert(!plna::catalog::EnforceEnrollIotCap(bind, "vip-12").ok);  // empty caps
    bind.caps = {"iot.room.vip-12"};
    assert(plna::catalog::EnforceEnrollIotCap(bind, "vip-12").ok);
    assert(!plna::catalog::EnforceEnrollIotCap(bind, "other").ok);
    bind.caps = {"net.wifi"};
    assert(!plna::catalog::EnforceEnrollIotCap(bind, "vip-12").ok);
    bind.present = false;
    bind.caps = {"iot.room.vip-12"};
    assert(!plna::catalog::EnforceEnrollIotCap(bind, "vip-12").ok);  // !enroll
    bind.present = true;

    bind.caps.clear();
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);  // empty
    bind.caps = {"session.room.vip-12"};
    assert(plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "other").ok);
    bind.caps = {"session.vip-12"};
    assert(plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
    bind.caps = {"iot.room.vip-12"};
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
    bind.present = false;
    bind.caps = {"session.room.vip-12"};
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
  }

  assert(draft["caps"].is_array() && draft["caps"].size() >= 2);
  assert(draft["caps"][0] == "iot.room.vip-12");
  assert(draft["caps"][1] == "session.room.vip-12");

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  assert(kp.public_key.size() == 32 && kp.private_key.size() == 32);
  assert(plna::catalog::SignEnrollProfile(draft, kp.private_key));
  assert(draft["sig"].get<std::string>() != "UNSIGNED");
  auto signed_ok =
      plna::catalog::VerifyEnrollSigned(draft, kp.public_key, 1'900'000'000);
  assert(signed_ok.ok);

  const auto qr = plna::catalog::EnrollQrPayload(draft);
  assert(!qr.empty() && qr.find('\n') == std::string::npos);
  assert(qr.find("  ") == std::string::npos);

  {
    namespace fs = std::filesystem;
    plna::test::PrivateTmpDir tmpdir("plna-enroll-reverify");
    const fs::path tmp = tmpdir.path;
    const fs::path cell = tmp / "data" / "system";
    fs::create_directories(cell);
    nlohmann::json persisted = draft;
    persisted["enrolled_at"] = 1'900'000'000;
    {
      std::ofstream o(cell / "enroll.json");
      o << persisted.dump(2);
    }
    {
      std::ofstream o(cell / "enroll.hub.pub", std::ios::binary);
      o.write(reinterpret_cast<const char*>(kp.public_key.data()),
              static_cast<std::streamsize>(kp.public_key.size()));
    }
    plna::catalog::EnrollBind bind;
    assert(plna::catalog::VerifyPersistedEnroll(tmp, 1'900'000'000, &bind).ok);
    assert(bind.present && bind.scope == "vip-12");
    fs::remove(cell / "enroll.hub.pub");
    assert(!plna::catalog::VerifyPersistedEnroll(tmp, 1'900'000'000, &bind).ok);
  }

  draft["scope"] = "tampered";
  assert(!plna::catalog::VerifyEnrollSigned(draft, kp.public_key, 1'900'000'000)
              .ok);

  std::cout << "test_enroll ok\n";
  return 0;
}
