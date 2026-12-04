#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>

#include "plna/catalog/enroll.hpp"
#include "plna/crypto/ed25519.hpp"

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

static int Run(const std::string& cmd) {
  const int rc = std::system(cmd.c_str());
  if (rc == -1) return 127;
  if (!WIFEXITED(rc)) return 127;
  return WEXITSTATUS(rc);
}

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int main() {
  const char* shell_env = std::getenv("PLNA_SHELL_BIN");
  const char* enroll_env = std::getenv("PLNA_ENROLL_BIN");
  const fs::path shell =
      shell_env ? fs::path(shell_env) : fs::path("system/plna-shell/plna-shell");
  const fs::path enroll = enroll_env
                              ? fs::path(enroll_env)
                              : fs::path("tools/plna-enroll/plna-enroll");
  if (!fs::exists(shell) || !fs::exists(enroll)) {
    std::cerr << "SKIP: plna-shell or plna-enroll missing\n";
    return 77;
  }

  const fs::path tmp = fs::temp_directory_path() / "plna-oobe-test";
  fs::remove_all(tmp);
  const fs::path root = tmp / "sys";
  fs::create_directories(root);

  // Blank device needs OOBE — tty without hub-pub must fail closed at enroll.
  // Use --oobe-apply for non-interactive path.

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  const auto priv = tmp / "hub.priv";
  const auto pub = tmp / "hub.pub";
  Require(plna::crypto::WriteKeyPairPem(kp, priv.string(), pub.string()),
          "keys");

  const auto profile = tmp / "enroll.json";
  {
    std::ostringstream cmd;
    cmd << enroll.string()
        << " mint --role club.room --site neon --scope vip-12 --name VIP "
        << "--exp " << (Now() + 86400) << " --priv " << priv.string()
        << " --hub-id neon --hub-ipv4 192.168.1.10 --hub-port 8743 -o "
        << profile.string();
    Require(Run(cmd.str()) == 0, "mint");
  }

  const fs::path hub_store = tmp / "hub-store";
  fs::create_directories(hub_store / "tls");
  {
    std::ofstream crt(hub_store / "tls" / "hub.crt");
    crt << "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n";
    std::ofstream tok(hub_store / "site.token");
    tok << "0123456789abcdef0123456789abcdef\n";
  }
  fs::create_directories(root / "data" / "system");
  {
    std::ofstream wifi(root / "data" / "system" / "wifi_profiles.json");
    wifi << R"({"trusted":[{"ssid":"PLNA-Store","priority":100}]})"
         << "\n";
  }
  ::setenv("PLNA_OOBE_ALLOW_WIFI_STUB", "1", 1);

  {
    std::ostringstream cmd;
    cmd << shell.string() << " --oobe-apply --root " << root.string()
        << " --enroll-profile " << profile.string() << " --hub-pub "
        << pub.string() << " --enroll-bin " << enroll.string()
        << " --hub-store " << hub_store.string()
        << " --owner-pin 'NeonClub7!'";
    const char* sec = std::getenv("PLNA_SECURITYD_BIN");
    if (sec) cmd << " --securityd-bin " << sec;
    Require(Run(cmd.str()) == 0, "oobe-apply");
  }

  Require(fs::exists(root / "data" / "system" / "enroll.json"), "enroll.json");
  Require(fs::exists(root / "data" / "system" / "locale.json"), "locale.json");
  Require(fs::exists(root / "data" / "system" / "kiosk.json"), "kiosk.json");
  Require(fs::exists(root / "data" / "system" / "wifi_profiles.json"), "wifi");
  Require(fs::exists(root / "data" / "system" / "owner_pin.json"), "owner pin");
  Require(fs::exists(root / "data" / "system" / "store_terminal.json"),
          "store terminal cfg");
  Require(fs::is_regular_file(root / "data" / "system" / "hub.tls.crt") &&
              !fs::is_symlink(root / "data" / "system" / "hub.tls.crt"),
          "hub.tls.crt installed");
  {
    std::ifstream in(root / "data" / "system" / "kiosk.json");
    auto j = nlohmann::json::parse(in);
    Require(j.value("mode", "") == "kiosk", "kiosk mode");
    Require(j.value("allow_install", true) == false, "no install");
    Require(j.value("allow_settings", true) == false, "settings gated");
  }
  {
    std::ifstream in(root / "data" / "system" / "locale.json");
    auto j = nlohmann::json::parse(in);
    Require(j.value("lang", "") == "en", "lang");
  }

  // Tampered profile must deny
  {
    std::ifstream in(profile);
    auto j = nlohmann::json::parse(in);
    j["scope"] = "evil";
    std::ofstream(profile) << j.dump(2);
  }
  const fs::path root2 = tmp / "sys2";
  fs::create_directories(root2);
  {
    std::ostringstream cmd;
    cmd << shell.string() << " --oobe-apply --root " << root2.string()
        << " --enroll-profile " << profile.string() << " --hub-pub "
        << pub.string() << " --enroll-bin " << enroll.string()
        << " --owner-pin 'NeonClub7!' >/dev/null 2>&1";
    Require(Run(cmd.str()) != 0, "tamper deny");
  }
  Require(!fs::exists(root2 / "data" / "system" / "enroll.json"),
          "no enroll on deny");

  fs::remove_all(tmp);
  std::cout << "test_oobe OK\n";
  return 0;
}
