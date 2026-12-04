#include <cassert>
#include <iostream>
#include <string>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/catalog/intents.hpp"
#include "plna/crypto/ed25519.hpp"

int main() {
  assert(plna::catalog::DeviceRoleKnown("club.room"));
  assert(!plna::catalog::DeviceRoleKnown("evil.root"));

  auto draft = plna::catalog::MakeEnrollDraft(
      "club.room", "neon-arena", "vip-12", "VIP №12", 2'000'000'000);
  auto ok = plna::catalog::ValidateEnrollProfile(draft);
  assert(ok.ok);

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
  }

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  assert(kp.public_key.size() == 32 && kp.private_key.size() == 32);
  assert(plna::catalog::SignEnrollProfile(draft, kp.private_key));
  assert(draft["sig"].get<std::string>() != "UNSIGNED");
  auto signed_ok =
      plna::catalog::VerifyEnrollSigned(draft, kp.public_key, 1'900'000'000);
  assert(signed_ok.ok);
  draft["scope"] = "tampered";
  assert(!plna::catalog::VerifyEnrollSigned(draft, kp.public_key, 1'900'000'000)
              .ok);

  std::cout << "test_enroll ok\n";
  return 0;
}
