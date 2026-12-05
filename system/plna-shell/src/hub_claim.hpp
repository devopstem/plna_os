#pragma once

#include <string>
#include <string_view>

namespace plna::shell {

// PC / mini-PC hub image only (boards/generic-pc-hub, profile site.hub).
// Never true for phone/tablet/panel terminal images.
bool IsHubPcBoard(const std::string& root);

// Blank hub PC that still needs first-boot claim (not terminal QR enroll).
bool NeedsHubClaim(const std::string& root);

// Blank non-hub device → existing terminal OOBE / QR enroll.
bool NeedsTerminalOobe(const std::string& root);

struct HubClaimInput {
  std::string lang = "en";       // en|ru
  std::string hub_name;          // e.g. "Game Club Minsk"
  std::string owner_pin;         // hub password: 8..32 mixed (ValidHubPassword)
  std::string wifi_ssid;         // empty = offline mode
};

// Hub PC password policy (stricter than terminal PIN).
bool ValidHubPassword(std::string_view pw, std::string* error);

// Persist locale, optional Wi-Fi, Owner PIN, Ed25519 under data/hub/keys/,
// self-signed site.hub enroll + desktop kiosk.json. Fail closed.
// If recovery_plaintext_out != nullptr, fills one-time recovery secret (scrub after show).
bool CompleteHubClaim(const std::string& root, const HubClaimInput& in,
                      std::string* error,
                      std::string* recovery_plaintext_out = nullptr);

}
