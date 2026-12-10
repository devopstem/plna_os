#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace plna::shell {

// Appliance dock — few key tools, macOS-style (no Start menu).
enum class HubHomeDock {
  Launchpad = 0,
  Store,
  Devices,
  Network,
  Settings,
  Lock,
  Count,
};

enum class HubHomePanel {
  None,
  Launchpad,
  Devices,
  Lock,
};

enum class HubHomeActionKind {
  None,
  OpenSettings,
  OpenNetworkSettings,
  LaunchPackage,
};

struct HubHomeAction {
  HubHomeActionKind kind = HubHomeActionKind::None;
  std::string package;
};

// Minted QR profiles under data/hub/enrolls (not live terminal inventory).
struct HubHomeEnrollMint {
  std::string file;   // basename only
  std::string label;  // scope · role · exp (or filename)
};

// Launchpad tile — package id for spawn + friendly label for paint.
struct HubHomeLaunchItem {
  std::string package;
  std::string label;
  std::string initials;
};

struct HubHomeUi {
  bool active = false;
  bool locked = false;
  HubHomePanel panel = HubHomePanel::None;
  bool panel_closing = false;
  double panel_alpha = 0.0;
  std::string hub_name = "PLNA Hub";
  std::string lang = "en";
  std::string wifi_ssid;  // preferred_ssid from file (may be pending)
  std::string wifi_line;  // live netd wifi_status (or netd offline)
  std::string lock_password;
  bool show_lock = true;
  bool caps_lock = false;
  std::string lock_error;
  double shake = 0;
  std::string status;
  // Display rows for legacy tests / Launchpad labels.
  std::vector<std::string> apps;
  // Clean package ids for Launchpad / Store launch (fail-closed spawn).
  std::vector<std::string> installed_packages;
  std::vector<HubHomeLaunchItem> launch_items;
  bool store_running = false;
  int hover_dock = -1;
  double hover_dock_f = -1.0;  // lerped magnification center
  std::string active_app_title = "PLNA OS";

  // Devices panel (mint list — not online fleet).
  std::string hub_role;
  bool hub_keys_ok = false;
  std::vector<HubHomeEnrollMint> enroll_mints;

  // F2×5 on lock → recovery (ADR-011). Shamir 3-of-5 shares.
  int f2_streak = 0;
  bool recovery_mode = false;
  int recovery_phase = 0;                          // 0=shares 1=new 2=confirm
  std::vector<std::string> recovery_share_inputs;  // size 3
  int recovery_share_slot = 0;                     // 0..2
  std::string recovery_new_pin;
  std::string recovery_new_confirm;
  // After successful reset: show fresh 3-of-5 before unlock.
  bool recovery_reissue = false;
  std::vector<std::string> recovery_shares;
  int recovery_view_index = 0;
  uint8_t recovery_seen_mask = 0;
};

struct HubHomeLayout {
  double cx = 480;
  double clock_y = 0;
  double name_y = 0;
  double sub_y = 0;
  double top_bar_h = 36;
  double dock_y = 0;
  double dock_icon = 52;
  double dock_gap = 22;
  double dock_pad = 18;
  double dock_x0 = 0;
  double dock_bar_x = 0;
  double dock_bar_w = 0;
  double dock_bar_h = 72;
  double panel_x = 0;
  double panel_y = 0;
  double panel_w = 420;
  double panel_h = 280;
  double lock_field_y = 0;
  double lock_btn_y = 0;
};

inline constexpr const char kHubStorePackage[] = "com.plna.hub.dashboard";

HubHomeLayout HubHomeMakeLayout(int width, int height);
double HubHomeDockX(const HubHomeLayout& L, int index);
double HubHomeDockScale(const HubHomeUi& ui, int index);
const char* HubHomeDockLabel(HubHomeDock kind, bool ru);
void HubHomeRequestPanel(HubHomeUi* ui, HubHomePanel panel);
void HubHomeUiInit(HubHomeUi* ui, const std::string& root);
void HubHomeUiRefresh(HubHomeUi* ui, const std::string& root);
// Lightweight netd wifi_status only (for top-bar poll).
void HubHomeUiRefreshNet(HubHomeUi* ui, const std::string& root);
bool HubHomeUiTick(HubHomeUi* ui);
bool HubHomeUiMotion(HubHomeUi* ui, double x, double y, int width, int height);
bool HubHomeUiClick(HubHomeUi* ui,
                    const std::string& root,
                    double x,
                    double y,
                    int width,
                    int height,
                    HubHomeAction* action);
bool HubHomeUiKey(HubHomeUi* ui,
                  const std::string& root,
                  uint32_t linux_code,
                  bool shift,
                  std::string_view text = {});

}  // namespace plna::shell
