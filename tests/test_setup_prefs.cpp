#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>

#include "setup.hpp"

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  const fs::path root =
      fs::temp_directory_path() / ("plna-setup-" + std::to_string(::getpid()));
  fs::remove_all(root);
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
  std::string err;
  Require(plna::shell::SaveUiPrefs(root.string(), p, &err), err.c_str());
  auto loaded = plna::shell::LoadUiPrefs(root.string());
  Require(loaded.lang == "ru", "lang");
  Require(loaded.theme == "graphite", "theme");
  Require(loaded.brightness == 70, "brightness");

  p.theme = "evil/../x";
  Require(!plna::shell::SaveUiPrefs(root.string(), p, &err), "bad theme deny");
  p.theme = "graphite";
  p.brightness = 5;
  Require(!plna::shell::SaveUiPrefs(root.string(), p, &err), "dim deny");

  fs::remove_all(root);
  std::cout << "test_setup_prefs OK\n";
  return 0;
}
