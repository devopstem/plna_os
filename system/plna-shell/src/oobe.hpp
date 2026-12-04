#pragma once

#include <string>
#include <vector>

namespace plna::shell {

enum class OobeStep {
  Language,
  Network,
  Enroll,
  Pin,
  Done,
};

struct OobeState {
  OobeStep step = OobeStep::Language;
  std::string lang = "en";
  std::string wifi_ssid;
  std::string status;  // last DENIED / OK line
  bool enrolled = false;
};

// True when enroll.json missing or not present (blank device).
bool NeedsOobe(const std::string& root);

// Persist language choice (data/system/locale.json).
bool WriteLocale(const std::string& root, const std::string& lang,
                 std::string* error);

// Trusted SSIDs from wifi_profiles / policy stub (no raw net).
std::vector<std::string> ListTrustedSsids(const std::string& root);

// Record stub connect into wifi_profiles.json (netd-compatible shape).
bool StubConnectWifi(const std::string& root, const std::string& ssid,
                     std::string* error);

// Prefer mediated netd wifi_connect_trusted; fall back to StubConnectWifi.
bool ConnectWifiViaNetd(const std::string& root, const std::string& ssid,
                        std::string* error);

// Copy hub_store/tls/hub.crt (or PLNA_HUB_TLS_CRT) → data/system/hub.tls.crt.
// No symlink follow. Optional when enroll has tls_pin_sha256.
bool InstallHubTlsCert(const std::string& root, const std::string& hub_store,
                       std::string* error);

// If enroll_path missing: camerad decode_qr on data/system/oobe_qr.png → write drop.
bool TryConsumeCameradQr(const std::string& root, const std::string& enroll_path,
                         std::string* error);

// Fail-closed: fork plna-enroll verify+apply. Writes kiosk.json on success.
bool ApplyEnrollFromFile(const std::string& root, const std::string& enroll_bin,
                         const std::string& profile_path,
                         const std::string& hub_pub_path,
                         const std::string& hub_store,
                         const std::string& packaged_bin, std::string* error);

// After successful enroll: kiosk on, install off.
bool WriteKioskAfterEnroll(const std::string& root,
                           const std::string& device_role, std::string* error);

// Persist enrolled hub endpoint for plna-stored --mode terminal.
// Does not copy a certificate. Apply should write data/system/hub.tls.crt
// when the hub cert is provided (netd fails closed without it or a pin).
bool WriteTerminalStoreConfig(const std::string& root, std::string* error);

// Resolve installed package entry binary under apps/<id>/rootfs/. Fail closed.
bool ResolveLauncherBinary(const std::string& root, const std::string& package_id,
                           std::string* out_bin, std::string* error);

// Interactive TTY OOBE (language → wifi → enroll → owner PIN). Returns 0 on enroll.
int RunOobeTty(const std::string& root, const std::string& enroll_bin,
               const std::string& hub_pub, const std::string& hub_store,
               const std::string& packaged_bin, const std::string& securityd_bin);

}  // namespace plna::shell
