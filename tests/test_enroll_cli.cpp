#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/crypto/ed25519.hpp"

namespace fs = std::filesystem;

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

static int Run(const std::string& cmd) {
  const int rc = std::system(cmd.c_str());
  if (rc == -1) return 127;
  if (!WIFEXITED(rc)) return 127;
  return WEXITSTATUS(rc);
}

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  const char* bin_env = std::getenv("PLNA_ENROLL_BIN");
  const fs::path bin =
      bin_env ? fs::path(bin_env)
              : fs::path("tools/plna-enroll/plna-enroll");
  if (!fs::exists(bin)) {
    std::cerr << "SKIP: plna-enroll not found at " << bin << "\n";
    return 77;
  }

  const fs::path tmp =
      fs::temp_directory_path() / "plna-enroll-cli-test";
  fs::remove_all(tmp);
  fs::create_directories(tmp);

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  const auto priv = tmp / "hub.priv";
  const auto pub = tmp / "hub.pub";
  Require(plna::crypto::WriteKeyPairPem(kp, priv.string(), pub.string()),
          "WriteKeyPairPem");

  const auto exp = Now() + 86400;
  const auto profile = tmp / "enroll.json";
  {
    std::ostringstream cmd;
    cmd << bin.string() << " mint --role club.room --site neon --scope vip-12 "
        << "--name VIP12 --exp " << exp << " --priv " << priv.string()
        << " --hub-id neon-hub --hub-ipv4 192.168.1.10 --hub-port 8743 "
        << " -o " << profile.string();
    Require(Run(cmd.str()) == 0, "mint");
  }
  Require(fs::file_size(profile) > 0, "mint wrote profile");
  {
    std::ostringstream cmd;
    cmd << bin.string() << " verify --profile " << profile.string()
        << " --pub " << pub.string();
    Require(Run(cmd.str()) == 0, "verify");
  }
  const fs::path sys = tmp / "sys";
  {
    std::ostringstream cmd;
    cmd << bin.string() << " apply --root " << sys.string()
        << " --profile " << profile.string() << " --pub " << pub.string();
    Require(Run(cmd.str()) == 0, "apply");
  }
  Require(fs::exists(sys / "data" / "system" / "enroll.json"), "enroll.json");
  Require(fs::exists(sys / "data" / "system" / "enroll.hub.pub"),
          "enroll.hub.pub");
  Require(fs::file_size(sys / "data" / "system" / "enroll.hub.pub") == 32,
          "hub.pub size");
  {
    std::ifstream in(sys / "data" / "system" / "device_role");
    std::string role;
    std::getline(in, role);
    Require(role == "club.room", "device_role");
  }
  {
    std::ifstream in(sys / "data" / "system" / "enroll.json");
    auto j = nlohmann::json::parse(in);
    Require(j.contains("caps") && j["caps"].is_array() && j["caps"].size() >= 2,
            "default iot+session caps");
    Require(j["caps"][0] == "iot.room.vip-12", "iot cap");
    Require(j["caps"][1] == "session.room.vip-12", "session cap");
    Require(j.contains("enrolled_at"), "enrolled_at local");
    Require(j.contains("hub") && j["hub"].is_object(), "hub object");
    Require(j["hub"].value("ipv4", "") == "192.168.1.10", "hub ipv4");
    Require(j["hub"].value("port", 0) == 8743, "hub port");
  }
  {
    plna::catalog::EnrollBind bind;
    Require(plna::catalog::VerifyPersistedEnroll(sys, Now(), &bind).ok,
            "re-verify after apply");
    Require(bind.scope == "vip-12", "re-verify scope");
  }
  const auto qr_out = tmp / "enroll.qr.txt";
  {
    std::ostringstream cmd;
    cmd << bin.string() << " qr --profile " << profile.string() << " -o "
        << qr_out.string();
    Require(Run(cmd.str()) == 0, "qr");
  }
  Require(fs::file_size(qr_out) > 0, "qr wrote payload");
  {
    std::ifstream in(qr_out);
    std::string line;
    std::getline(in, line);
    Require(!line.empty() && line.find("  ") == std::string::npos, "qr compact");
    auto j = nlohmann::json::parse(line);
    Require(j.contains("sig") && j["sig"] != "UNSIGNED", "qr signed");
  }

  {
    std::ifstream in(profile);
    auto j = nlohmann::json::parse(in);
    j["scope"] = "evil";
    std::ofstream(profile) << j.dump(2);
  }
  {
    std::ostringstream cmd;
    cmd << bin.string() << " verify --profile " << profile.string()
        << " --pub " << pub.string() << " >/dev/null 2>&1";
    Require(Run(cmd.str()) != 0, "tamper must deny");
  }

  fs::remove_all(tmp);
  std::cout << "test_enroll_cli OK\n";
  return 0;
}
