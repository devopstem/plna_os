#pragma once

#include <string>
#include <vector>

namespace plna::shell {

struct KioskPolicy {
  bool enabled = false;
  std::string mode = "desktop";  // desktop | kiosk | soft
  std::string launcher_package;
  bool allow_install = true;
  // Fail closed when kiosk.json missing (Hub partial-claim / blank policy).
  bool allow_settings = false;
  // "owner_pin" → exit/settings require PIN (fail closed: refuse without UI).
  std::string settings_gate;
};

struct ShellOptions {
  std::string root = "sysroot";
  std::string theme = "glass_neon";
  bool nested = true;  // own Wayland compositor socket
  std::string nested_socket = "plna-0";
  std::vector<std::string> launch;  // apps to start on nested display
  bool kiosk = false;               // force kiosk even without policy file
  // Wayland OOBE (blank device)
  std::string hub_pub;
  std::string enroll_bin = "plna-enroll";
  std::string hub_store;
  std::string packaged_bin;
  // Empty → {root}/plna/seed-packages during Hub claim.
  std::string seed_packages_dir;
  std::string securityd_bin = "securityd";
};

// Opens host Wayland window with glass/neon HUD (+ nested compositor).
int RunWaylandShell(const ShellOptions& opt);

}  // namespace plna::shell
