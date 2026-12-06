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
  std::cout << "test_setup_prefs OK\n";
  return 0;
}
