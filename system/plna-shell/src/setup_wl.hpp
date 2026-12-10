#pragma once

#include <cairo/cairo.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "oobe.hpp"
#include "setup.hpp"

namespace plna::shell {

enum class SetupStep { Pin, Menu, ChangePin, ConfirmReset, Done };

// System Settings sections (F2) — Win11-like IA for Hub admins.
enum class SetupPanel {
  System = 0,
  Network,
  Appearance,
  Security,
  Danger,
};

struct SetupUi {
  SetupStep step = SetupStep::Menu;
  SetupPanel panel = SetupPanel::System;
  UiPrefs prefs;
  std::string pin;
  std::string status = "System settings";
  std::string search;
  bool search_focus = false;
  int theme_index = 0;
  bool open = false;
  bool need_pin = false;
  bool unlocked = false;
  bool reboot_hint = false;

  // Network
  std::vector<WifiScanEntry> wifi_scan;
  int wifi_index = -1;
  int wifi_scroll = 0;
  std::string wifi_line = "netd —";

  // Security / change password
  std::string pin_cur;
  std::string pin_new;
  std::string pin_confirm;
  int pin_field = 0;  // 0=current 1=new 2=confirm
  std::string hub_pubkey_fp = "—";

  // System
  std::string hub_name = "PLNA Hub";
  std::string ota_line = "updated —";
  std::string about_line = "PLNA OS";
  std::string power_line = "powerd —";  // live status/battery or offline

  // Danger Zone
  std::string reset_pin;
  // Set after successful FactoryResetHub — shell must re-enter Hub OOBE.
  bool reclaim_hub = false;

  // One-shot toast request for shell overlay (Save / DENIED).
  bool toast_pending = false;
  bool toast_error = false;
  std::string toast_text;
};

void SetupUiOpen(SetupUi* ui,
                 const std::string& root,
                 bool require_pin,
                 SetupPanel initial = SetupPanel::System);
void SetupUiClose(SetupUi* ui);
void SetupUiRefresh(SetupUi* ui, const std::string& root);

bool SetupUiClick(SetupUi* ui, const std::string& root, double x, double y, int width, int height);
// linux_code = evdev KEY_*; shift from seat modifiers.
bool SetupUiKey(SetupUi* ui,
                const std::string& root,
                uint32_t linux_code,
                bool shift = false,
                bool caps = false,
                std::string_view text = {});

// Cairo paint for Settings overlay (panel + sidebar).
void SetupUiPaint(
    cairo_t* cr, const SetupUi& ui, int width, int height, double ar, double ag, double ab);

}  // namespace plna::shell
