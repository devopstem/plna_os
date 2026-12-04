#pragma once

#include "setup.hpp"

#include <cstdint>
#include <string>

namespace plna::shell {

enum class SetupStep { Pin, Menu, Done };

// BIOS-style system setup (PC / hub). Seat-driven.
struct SetupUi {
  SetupStep step = SetupStep::Menu;
  UiPrefs prefs;
  std::string pin;
  std::string status = "SYSTEM SETUP";
  int theme_index = 0;
  bool open = false;
  bool need_pin = false;
  bool unlocked = false;
};

void SetupUiOpen(SetupUi* ui, const std::string& root, bool require_pin);
void SetupUiClose(SetupUi* ui);

bool SetupUiClick(SetupUi* ui, const std::string& root, double x, double y);
// linux_code = evdev KEY_*; shift from seat modifiers (Hub passwords are mixed).
bool SetupUiKey(SetupUi* ui, const std::string& root, uint32_t linux_code,
                bool shift = false);

}
