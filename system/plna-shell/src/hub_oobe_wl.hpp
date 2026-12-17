#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "hub_claim.hpp"
#include "oobe.hpp"

namespace plna::shell {

enum class HubOobeStep {
  Language,
  Network,
  Sphere,    // vertical: game_club | retail | smart_home
  Role,      // site.hub (Server) — room/POS terminals enroll via QR
  SiteName,  // human site / hub label
  Password,
  Keys,
  Recovery,  // one-time recovery code / QR after claim
  Login,
  Splash,
  Done,
};

inline constexpr int kHubWifiVisible = 4;
inline constexpr size_t kHubPasswordMax = 32;

struct HubOobeUi {
  HubOobeStep step = HubOobeStep::Language;
  std::string lang = "en";
  std::string wifi_ssid;
  int wifi_index = -1;
  int wifi_scroll = 0;
  std::vector<WifiScanEntry> wifi_scan;
  bool wifi_scanning = false;
  std::string wifi_scan_source;      // nmcli | empty | no-nmcli | no-netd
  std::string domain = "game_club";  // sphere id
  int sphere_index = 0;
  std::string device_role = "site.hub";
  int role_index = 0;
  std::string hub_name = "Game Club";
  int name_index = 0;
  std::string password;
  std::string password_confirm;
  // Dual-field password step: 0 = create, 1 = confirm (both visible).
  int password_focus = 0;
  // Legacy name kept for title/status; true while confirm still empty/unfocused.
  bool password_first = true;
  // Swallow Enter/Next briefly after focus changes (key-repeat).
  int password_confirm_gate = 0;
  bool show_password = false;  // masked; hardware keyboard only (no Hide/OSK chrome)
  bool osk_shift = false;
  bool caps_lock = false;
  std::string login_password;
  bool show_login = false;
  bool login_error = false;
  double login_shake = 0;
  std::string field_error;  // shown under password / login field
  // Shamir 3-of-5 shares (plaintext once). Scrub after custody Continue.
  std::vector<std::string> recovery_shares;
  int recovery_view_index = 0;     // 0..4 while showing shares
  uint8_t recovery_seen_mask = 0;  // bit i set after viewing share i
  int f2_streak = 0;               // F2×5 on Login → recovery entry
  bool recovery_entry = false;     // Login: enter recovery shares path
  // Collect exactly 3 shares, then new PIN + confirm.
  std::vector<std::string> recovery_share_inputs;  // size 3
  int recovery_share_slot = 0;                     // 0..2 while phase==0
  std::string recovery_new_pin;
  std::string recovery_new_confirm;
  int recovery_phase = 0;  // 0=shares 1=new pin 2=confirm
  std::string status = "Select language";
  // Passed through to Hub claim. Empty seed dir uses {root}/plna/seed-packages.
  std::string seed_packages_dir;
  std::string packaged_bin;
  bool open = false;
  bool done = false;
  bool go_dashboard = false;
  std::chrono::steady_clock::time_point splash_until{};
};

// Group base32 for display: XXXX-XXXX-... (legacy / share body).
std::string FormatRecoveryDisplay(std::string_view secret);
// Encoded share "1BODY..." → "1: XXXX-XXXX-...".
std::string FormatEncodedRecoveryShare(std::string_view encoded);

struct HubOobeLayout {
  double cx = 480;
  double title_y = 200;
  double lang_y = 250;
  double lang_w = 150;
  double lang_h = 52;
  double lang_gap = 24;
  double en_x = 0;
  double ru_x = 0;
  double cont_y = 330;
  double cont_w = 160;
  double cont_h = 48;
  double cont_x = 0;
  double back_w = 140;
  double back_h = 48;
  double back_x = 0;
  double back_y = 0;
  double next_x = 0;
  double next_y = 0;
  double next_w = 160;
  double next_h = 48;
  double offline_y = 240;
  double offline_w = 260;
  double offline_h = 48;
  double offline_x = 0;
  double list_y0 = 310;
  double list_w = 380;
  double list_h = 40;
  double list_gap = 8;
  double list_x = 0;
  double list_frame_h = 0;
  double scroll_y = 0;
  double scroll_w = 72;
  double scroll_h = 36;
  double scroll_up_x = 0;
  double scroll_dn_x = 0;
  double field_y = 210;
  double field_w = 340;
  double field_h = 44;
  double field_x = 0;
  double confirm_y = 262;  // second password field (Password step)
  double toggle_y = 262;
  double toggle_w = 110;
  double toggle_h = 36;
  double toggle_x = 0;
  double clear_x = 0;
  double clear_y = 262;
  double clear_w = 110;
  double clear_h = 36;
  double profile_y0 = 240;
  double profile_w = 300;
  double profile_h = 44;
  double profile_gap = 10;
  double profile_x = 0;
  double login_y = 210;
  double login_btn_y = 360;
  // On-screen keyboard (password / login)
  double osk_y0 = 310;
  double osk_key_w = 34;
  double osk_key_h = 32;
  double osk_gap = 4;
  double osk_row_h = 36;
};

// OSK rows: letters lowercase; Shift XOR Caps for letters; Shift alone for
// digits (row0 becomes !@#$%^&*() while Shift is latched). Special: Sh/Bk/Sp.
// Password/Login no longer draw OSK (hardware keyboard). Kept for tests / reuse.
inline constexpr const char* kHubOskRows[] = {
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm!@#",
    "Sh|Sp|Bk|.-_",
};
inline constexpr const char* kHubOskRowsRu[] = {
    "1234567890",
    "йцукенгшщз",
    "фывапролдж",
    "ячсмитьбю.",
    "Sh|Sp|Bk|.-_",
};
inline constexpr int kHubOskRowCount = 5;

struct HubOskKey {
  double x = 0;
  double y = 0;
  double w = 0;
  double h = 0;
  std::string label;
  bool lit = false;
};

HubOobeLayout HubOobeMakeLayout(int width, HubOobeStep step = HubOobeStep::Language);
const char* HubOobeTitle(const HubOobeUi& ui);
int HubOobeStepIndex(HubOobeStep s);
inline constexpr int kHubOobeRailSteps = 7;

// Chip labels for Sphere / Role / SiteName steps (ru from ui.lang).
int HubOobeSphereCount();
const char* HubOobeSphereLabel(const HubOobeUi& ui, int index);
int HubOobeRoleChipCount(const HubOobeUi& ui);
const char* HubOobeRoleChipLabel(const HubOobeUi& ui, int index);
bool HubOobeRoleChipClaimable(const HubOobeUi& ui, int index);
int HubOobeNamePresetCount(const HubOobeUi& ui);
const char* HubOobeNamePresetLabel(const HubOobeUi& ui, int index);
std::vector<HubOskKey> HubOobeOskKeys(const HubOobeLayout& L,
                                      bool shift,
                                      bool caps,
                                      bool russian = false);

void HubOobeUiInit(HubOobeUi* ui, const std::string& root);
void HubOobeUiRefreshScan(HubOobeUi* ui, const std::string& root);
bool HubOobeUiClick(HubOobeUi* ui, const std::string& root, double x, double y, int width);
bool HubOobeUiKey(HubOobeUi* ui,
                  const std::string& root,
                  uint32_t linux_code,
                  bool shift,
                  std::string_view text = {});
bool HubOobeUiScroll(HubOobeUi* ui, int discrete_steps);
bool HubOobeUiTick(HubOobeUi* ui);
bool HubOobeUiAppendChar(HubOobeUi* ui, char ch);

}  // namespace plna::shell
