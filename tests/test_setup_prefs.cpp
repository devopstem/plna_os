#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>

#include "setup.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  plna::test::PrivateTmpDir tmpdir("plna-setup");
  const fs::path root = tmpdir.path;
  fs::create_directories(root / "plna" / "themes");
  fs::create_directories(root / "data" / "system");
  {
    std::ofstream o(root / "plna" / "themes" / "glass_neon.json");
    o << R"({"name":"glass_neon","accent":"#39FF14","background":"#070A0F"})"
      << "\n";
    std::ofstream g(root / "plna" / "themes" / "graphite.json");
    g << R"({"name":"graphite","accent":"#7DD3FC","background":"#0B0F14"})"
      << "\n";
  }

  auto ids = plna::shell::ListThemeIds(root.string());
  Require(ids.size() >= 2, "themes listed");

  plna::shell::UiPrefs p;
  p.lang = "ru";
  p.theme = "graphite";
  p.brightness = 70;
  p.font_scale = "large";
  std::string err;
  Require(plna::shell::SaveUiPrefs(root.string(), p, &err), err.c_str());
  auto loaded = plna::shell::LoadUiPrefs(root.string());
  Require(loaded.lang == "ru", "lang");
  Require(loaded.theme == "graphite", "theme");
  Require(loaded.brightness == 70, "brightness");
  Require(loaded.font_scale == "large", "font_scale");

  p.theme = "evil/../x";
  Require(!plna::shell::SaveUiPrefs(root.string(), p, &err), "bad theme deny");
  p.theme = "graphite";
  p.brightness = 5;
  Require(!plna::shell::SaveUiPrefs(root.string(), p, &err), "dim deny");
  p.brightness = 70;
  p.font_scale = "huge";
  Require(!plna::shell::SaveUiPrefs(root.string(), p, &err), "font deny");
  Require(plna::shell::FontScaleOk("small"), "small ok");
  Require(plna::shell::FontScaleOk("medium"), "medium ok");
  Require(!plna::shell::FontScaleOk("xl"), "xl deny");
  Require(plna::shell::FontScaleMul("large") > 1.0, "large mul");
  Require(plna::shell::FontScaleMul("small") < 1.0, "small mul");

  // Scaffold without themes/ stamp: builtin glass_neon must still Save.
  {
    plna::test::PrivateTmpDir bare("plna-setup-bare");
    fs::create_directories(bare.path / "data" / "system");
    plna::shell::UiPrefs bp;
    bp.lang = "en";
    bp.theme = "glass_neon";
    bp.brightness = 90;
    bp.font_scale = "medium";
    std::string berr;
    Require(plna::shell::SaveUiPrefs(bare.path.string(), bp, &berr),
            berr.c_str());
    Require(fs::is_regular_file(bare.path / "data" / "system" / "ui_prefs.json"),
            "ui_prefs written without themes dir");
    Require(fs::is_regular_file(bare.path / "data" / "system" / "locale.json"),
            "locale written");
    bp.theme = "graphite";
    Require(!plna::shell::SaveUiPrefs(bare.path.string(), bp, &berr),
            "non-builtin missing theme deny");
  }

  std::cout << "test_setup_prefs OK\n";
  return 0;
}
