#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace plna::shell {

enum class HubHomePanel {
  None,
  Apps,
  Devices,
  Network,
  Lock,
};

enum class HubHomeDock {
  Apps = 0,
  Devices,
  Network,
  Settings,
  Lock,
  Count,
};

struct HubHomeUi {
  bool active = false;
  bool locked = false;
  HubHomePanel panel = HubHomePanel::None;
  std::string hub_name = "PLNA Hub";
  std::string lang = "en";
  std::string wifi_ssid;
  std::string lock_password;
  bool show_lock = true;
  std::string lock_error;
  double shake = 0;
  std::string status;
  std::vector<std::string> apps;
  // F2×5 on lock → recovery (ADR-011). Not derived from owner PIN.
  int f2_streak = 0;
  bool recovery_mode = false;
  int recovery_phase = 0;  // 0=code 1=new 2=confirm
  std::string recovery_input;
  std::string recovery_new_pin;
  std::string recovery_new_confirm;
};

struct HubHomeLayout {
  double cx = 480;
  double clock_y = 0;
  double name_y = 0;
  double dock_y = 0;
  double dock_icon = 44;
  double dock_gap = 28;
  double dock_x0 = 0;
  double panel_x = 0;
  double panel_y = 0;
  double panel_w = 420;
  double panel_h = 280;
  double lock_field_y = 0;
  double lock_btn_y = 0;
};

HubHomeLayout HubHomeMakeLayout(int width, int height);
double HubHomeDockX(const HubHomeLayout& L, int index);
void HubHomeUiInit(HubHomeUi* ui, const std::string& root);
void HubHomeUiRefresh(HubHomeUi* ui, const std::string& root);
bool HubHomeUiTick(HubHomeUi* ui);
bool HubHomeUiClick(HubHomeUi* ui, const std::string& root, double x, double y,
                    int width, int height, bool* open_settings);
bool HubHomeUiKey(HubHomeUi* ui, const std::string& root, uint32_t linux_code,
                  bool shift);

}
