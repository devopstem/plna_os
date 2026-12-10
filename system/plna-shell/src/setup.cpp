#include "setup.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

bool WriteLocaleFile(const std::string& root, const std::string& lang, std::string* error) {
  if (lang != "en" && lang != "ru" && lang != "be") {
    if (error)
      *error = "DENIED: lang must be en|ru|be";
    return false;
  }
  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  json j{{"lang", lang}, {"source", "setup"}};
  std::ofstream o(cell / "locale.json");
  if (!o) {
    if (error)
      *error = "DENIED: cannot write locale.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

}  // namespace

bool FontScaleOk(std::string_view scale) {
  return scale == "small" || scale == "medium" || scale == "large";
}

double FontScaleMul(std::string_view scale) {
  if (scale == "small")
    return 0.90;
  if (scale == "large")
    return 1.18;
  return 1.0;
}

UiPrefs LoadUiPrefs(const std::string& root) {
  UiPrefs p;
  const fs::path locale = fs::path(root) / "data" / "system" / "locale.json";
  if (fs::is_regular_file(locale)) {
    try {
      std::ifstream in(locale);
      auto j = json::parse(in);
      const auto lang = j.value("lang", "en");
      if (lang == "en" || lang == "ru" || lang == "be")
        p.lang = lang;
    } catch (...) {
    }
  }
  const fs::path prefs = fs::path(root) / "data" / "system" / "ui_prefs.json";
  if (fs::is_regular_file(prefs)) {
    try {
      std::ifstream in(prefs);
      auto j = json::parse(in);
      const auto theme = j.value("theme", p.theme);
      if (ThemeExists(root, theme))
        p.theme = theme;
      int b = j.value("brightness", p.brightness);
      if (b < 20)
        b = 20;
      if (b > 100)
        b = 100;
      p.brightness = b;
      const auto fs_scale = j.value("font_scale", p.font_scale);
      if (FontScaleOk(fs_scale))
        p.font_scale = fs_scale;
    } catch (...) {
    }
  }
  return p;
}

bool SaveUiPrefs(const std::string& root, const UiPrefs& prefs, std::string* error) {
  if (prefs.lang != "en" && prefs.lang != "ru" && prefs.lang != "be") {
    if (error)
      *error = "DENIED: lang";
    return false;
  }
  if (!ThemeExists(root, prefs.theme)) {
    if (error)
      *error = "DENIED: unknown theme";
    return false;
  }
  if (prefs.brightness < 20 || prefs.brightness > 100) {
    if (error)
      *error = "DENIED: brightness";
    return false;
  }
  if (!FontScaleOk(prefs.font_scale)) {
    if (error)
      *error = "DENIED: font_scale";
    return false;
  }
  if (!WriteLocaleFile(root, prefs.lang, error))
    return false;
  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  json j{{"theme", prefs.theme},
         {"brightness", prefs.brightness},
         {"font_scale", prefs.font_scale},
         {"source", "setup"}};
  std::ofstream o(cell / "ui_prefs.json");
  if (!o) {
    if (error)
      *error = "DENIED: cannot write ui_prefs.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

std::vector<std::string> ListThemeIds(const std::string& root) {
  std::vector<std::string> out;
  const fs::path dir = fs::path(root) / "plna" / "themes";
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) {
    out.push_back("glass_neon");
    return out;
  }
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    if (!e.is_regular_file())
      continue;
    if (e.path().extension() != ".json")
      continue;
    out.push_back(e.path().stem().string());
  }
  if (out.empty())
    out.push_back("glass_neon");
  std::sort(out.begin(), out.end());
  return out;
}

bool ThemeExists(const std::string& root, const std::string& theme) {
  if (theme.empty() || theme.find("..") != std::string::npos ||
      theme.find('/') != std::string::npos) {
    return false;
  }
  if (fs::is_regular_file(fs::path(root) / "plna" / "themes" / (theme + ".json"))) {
    return true;
  }
  // Match ListThemeIds fallback: scaffold sysroots may omit themes/ stamp.
  // Builtin default must still Save — otherwise Settings Save always DENIED.
  return theme == "glass_neon";
}

}  // namespace plna::shell
