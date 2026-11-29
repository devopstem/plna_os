#include "tty_hud.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {

namespace {

json LoadTheme(const fs::path& root, const std::string& name) {
  const auto p = root / "plna" / "themes" / (name + ".json");
  std::ifstream in(p);
  if (!in) {
    return json{{"name", name},
                {"accent", "#39FF14"},
                {"blur_px", 24}};
  }
  return json::parse(in);
}

void NeonLine(char c = '=') {
  std::cout << "\033[38;2;57;255;20m";
  for (int i = 0; i < 56; ++i) std::cout << c;
  std::cout << "\033[0m\n";
}

}  // namespace

int RunTtyHud(const std::string& root, const std::string& theme_name) {
  auto theme = LoadTheme(root, theme_name);
  NeonLine();
  std::cout << "\033[1;38;2;57;255;20m  PLNA SHELL\033[0m  ·  Security by "
               "devopstem\n";
  std::cout << "  theme: " << theme.value("name", theme_name)
            << "  accent: " << theme.value("accent", "#39FF14")
            << "  blur: " << theme.value("blur_px", 24) << "px\n";

  const auto kiosk_path = fs::path(root) / "data" / "system" / "kiosk.json";
  if (fs::exists(kiosk_path)) {
    std::ifstream in(kiosk_path);
    auto k = json::parse(in);
    std::cout << "  kiosk: " << k.value("mode", "?")
              << "  launcher: " << k.value("launcher_package", "(none)") << "\n";
  } else {
    std::cout << "  kiosk: off\n";
  }
  NeonLine('-');

  const auto ipc = fs::path(root) / "run" / "plna-ipc";
  const struct {
    const char* name;
    fs::path path;
  } socks[] = {
      {"ipcd", ipc / "ipcd.sock"},
      {"datad", ipc / "datad.sock"},
      {"notifd", ipc / "notifd.sock"},
      {"netd", ipc / "netd.sock"},
      {"camerad", ipc / "camerad.sock"},
      {"voiced", ipc / "voiced.sock"},
      {"bled", ipc / "bled.sock"},
      {"mqttd", ipc / "mqttd.sock"},
      {"gpiod", ipc / "gpiod.sock"},
      {"usbd", ipc / "usbd.sock"},
      {"powerd", ipc / "powerd.sock"},
      {"locd", ipc / "locd.sock"},
      {"audiod", ipc / "audiod.sock"},
      {"inputd", ipc / "inputd.sock"},
      {"updated", ipc / "updated.sock"},
  };
  std::cout << "  services:\n";
  for (const auto& s : socks) {
    const bool up = fs::exists(s.path);
    std::cout << "    " << (up ? "\033[32m●\033[0m" : "\033[31m○\033[0m") << " "
              << s.name;
    if (std::string(s.name) == "voiced" && up) {
      std::cout << "  (Daemon orb)";
    }
    std::cout << "\n";
  }

  std::cout << "  packages:\n";
  const auto reg = fs::path(root) / "data" / "system" / "packages";
  if (fs::exists(reg)) {
    for (const auto& e : fs::directory_iterator(reg)) {
      if (e.path().extension() == ".json") {
        std::ifstream in(e.path());
        auto m = json::parse(in);
        std::cout << "    · " << m.value("package", "?") << "  v"
                  << m.value("version", "?") << "\n";
      }
    }
  } else {
    std::cout << "    (none)\n";
  }
  NeonLine();
  return 0;
}

}  // namespace plna::shell
