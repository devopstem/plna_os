#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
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
bool WriteLocale(const std::string& root, const std::string& lang, std::string* error);

// Trusted SSIDs from wifi_profiles / policy stub (no raw net).
std::vector<std::string> ListTrustedSsids(const std::string& root);

struct WifiScanEntry {
  std::string ssid;
  int signal = 0;
  std::string security;
};

// Mediated netd wifi_scan (nmcli). Empty if netd down / no radio.
// source_out: nmcli | empty | no-nmcli | no-netd | denied (optional).
std::vector<WifiScanEntry> ScanWifiViaNetd(const std::string& root,
                                           std::string* source_out = nullptr);

// Mediated netd wifi_status → short UI line (fail closed: "netd offline").
std::string WifiStatusViaNetd(const std::string& root);

// Append SSID to trusted allowlist + preferred fields (0600). Does not associate.
bool PersistPreferredWifi(const std::string& root, const std::string& ssid, std::string* error);

// Clear preferred/active SSID via netd wifi_forget when up.
bool ClearPreferredWifi(const std::string& root, std::string* error);

// Lab-only file write when netd is down (PLNA_OOBE_ALLOW_WIFI_STUB=1).
bool StubConnectWifi(const std::string& root, const std::string& ssid, std::string* error);

// Mediated netd wifi_connect_trusted (nmcli, or stub-demo under PLNA_DEMO=1).
bool ConnectWifiViaNetd(const std::string& root, const std::string& ssid, std::string* error);

// Copy hub_store/tls/hub.crt (+ site.token) → data/system/. Fail closed when
// enroll hub has no tls_pin_sha256 and no cert. No symlink follow.
bool InstallHubTlsCert(const std::string& root,
                       const std::string& hub_store,
                       const std::string& profile_path,
                       std::string* error);

// If enroll_path missing: camerad decode_qr on data/system/oobe_qr.png → write drop.
bool TryConsumeCameradQr(const std::string& root,
                         const std::string& enroll_path,
                         std::string* error);

// Fail-closed: fork plna-enroll verify+apply. Writes kiosk.json on success.
bool ApplyEnrollFromFile(const std::string& root,
                         const std::string& enroll_bin,
                         const std::string& profile_path,
                         const std::string& hub_pub_path,
                         const std::string& hub_store,
                         const std::string& packaged_bin,
                         std::string* error);

// After successful enroll: kiosk/desktop policy from device_role.
// Optional domain (Hub claim) enables vertical seed fields on site.hub.
bool WriteKioskAfterEnroll(const std::string& root,
                           const std::string& device_role,
                           std::string* error,
                           std::string_view domain = {});

// Hub claim only: write data/system/domain_seed.json for the chosen vertical.
// Does not install .plna blobs (packaged/store follow-up); fail closed on unknown domain.
bool WriteDomainSeedAfterHubClaim(const std::string& root,
                                  std::string_view domain,
                                  std::string* error);

// Hub claim: create data/hub-store (pkgs/tls/publishers), mint site.token (0600),
// write empty signed index.json + wishlist from domain_seed. Needs hub priv seed.
bool InitHubStoreAfterClaim(const std::string& root,
                            const std::string& site_id,
                            std::string_view domain,
                            std::span<const uint8_t> hub_priv_seed32,
                            std::string* error);

// Ingest a single <id>-<ver>.plna directory OR a seed folder of such dirs into
// data/hub-store/pkgs/ (+ legacy top-level copy), mirror publisher.pub, resign
// index.json. Fail closed on symlink/bad sig/layout.
bool IngestLocalPlnaToHubStore(const std::string& root,
                               const std::string& src_plna_dir,
                               std::span<const uint8_t> hub_priv_seed32,
                               std::string* error);

// Empty seed_packages_dir selects {root}/plna/seed-packages.
// Missing seed-packages → DENIED (factory Hub must ship blobs). Escape only
// with PLNA_ALLOW_EMPTY_HUB_SEED=1 (tests/dev; never default-on).
// Existing dir: every hub_packages + store_packages blob must be present;
// ingest all .plna; packaged-install required hub_packages (required defaults
// true) and every store_packages entry. Fail closed.
bool ApplyHubDomainPackages(const std::string& root,
                            const std::string& seed_packages_dir,
                            const std::string& packaged_bin,
                            std::span<const uint8_t> hub_priv_seed32,
                            std::string* error);

// Persist enrolled hub endpoint for plna-stored --mode terminal.
// Does not copy a certificate. Apply should write data/system/hub.tls.crt
// when the hub cert is provided (netd fails closed without it or a pin).
bool WriteTerminalStoreConfig(const std::string& root, std::string* error);

// Resolve installed package entry binary under apps/<id>/rootfs/. Fail closed.
bool ResolveLauncherBinary(const std::string& root,
                           const std::string& package_id,
                           std::string* out_bin,
                           std::string* error);

// Interactive TTY OOBE (language → wifi → enroll → owner PIN). Returns 0 on enroll.
int RunOobeTty(const std::string& root,
               const std::string& enroll_bin,
               const std::string& hub_pub,
               const std::string& hub_store,
               const std::string& packaged_bin,
               const std::string& securityd_bin);

}  // namespace plna::shell
