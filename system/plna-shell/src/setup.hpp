#pragma once

#include <string>
#include <vector>

namespace plna::shell {

// PC / hub "BIOS" prefs — data/system/ui_prefs.json (+ locale.json for lang).
struct UiPrefs {
  std::string lang = "en";
  std::string theme = "glass_neon";
  int brightness = 100;  // 20..100 — shell dim until powerd backlight
};

UiPrefs LoadUiPrefs(const std::string& root);
bool SaveUiPrefs(const std::string& root, const UiPrefs& prefs, std::string* error);

// Theme ids shipped under plna/themes (fail closed on unknown).
std::vector<std::string> ListThemeIds(const std::string& root);
bool ThemeExists(const std::string& root, const std::string& theme);

}
