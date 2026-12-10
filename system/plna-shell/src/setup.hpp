#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace plna::shell {

// PC / hub "BIOS" prefs — data/system/ui_prefs.json (+ locale.json for lang).
struct UiPrefs {
  std::string lang = "en";
  std::string theme = "glass_neon";
  int brightness = 100;  // 20..100 — shell dim until powerd backlight
  // UI scale: small | medium | large (fail closed on unknown).
  std::string font_scale = "medium";
};

UiPrefs LoadUiPrefs(const std::string& root);
bool SaveUiPrefs(const std::string& root, const UiPrefs& prefs, std::string* error);

bool FontScaleOk(std::string_view scale);
// UI text multiplier from font_scale (small/medium/large).
double FontScaleMul(std::string_view scale);

// Theme ids shipped under plna/themes (fail closed on unknown).
std::vector<std::string> ListThemeIds(const std::string& root);
bool ThemeExists(const std::string& root, const std::string& theme);

}  // namespace plna::shell
