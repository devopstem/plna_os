#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace plna::shell {

// PC / mini-PC hub image only (boards/generic-pc-hub, profile site.hub).
// Never true for phone/tablet/panel terminal images.
bool IsHubPcBoard(const std::string& root);

// Blank hub PC that still needs first-boot claim (not terminal QR enroll).
bool NeedsHubClaim(const std::string& root);

// Blank non-hub device → existing terminal OOBE / QR enroll.
bool NeedsTerminalOobe(const std::string& root);

struct HubClaimInput {
  std::string lang = "en";  // en|ru
  std::string hub_name;     // e.g. "Game Club Minsk"
  std::string owner_pin;    // hub password: 8..32 mixed (ValidHubPassword)
  std::string wifi_ssid;    // empty = offline mode
  // Vertical (ADR-012 domains). Hub claim always device_role site.hub.
  std::string domain = "game_club";
  // Empty → {root}/plna/seed-packages. Missing directory does not fail claim.
  std::string seed_packages_dir;
  // packaged binary (install TCB). Required when the seed directory exists
  // and domain_seed lists required hub packages.
  std::string packaged_bin;
};

// Hub PC password policy (stricter than terminal PIN).
bool ValidHubPassword(std::string_view pw, std::string* error);

// Persist locale, optional Wi-Fi, Owner PIN, Ed25519 under data/hub/keys/,
// self-signed site.hub enroll + desktop kiosk.json. Fail closed.
// If recovery_shares_out != nullptr, fills Shamir 3-of-5 share strings
// (scrub after custody handoff). Master secret never leaves harden.
bool CompleteHubClaim(const std::string& root,
                      const HubClaimInput& in,
                      std::string* error,
                      std::vector<std::string>* recovery_shares_out = nullptr);

// Danger Zone: verify owner PIN then wipe site secrets (Hub or terminal).
// Fail closed: returns false if critical paths still exist after wipe.
bool FactoryResetHub(const std::string& root, std::string_view owner_pin, std::string* error);

}  // namespace plna::shell
