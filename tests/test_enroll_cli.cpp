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
  {
    std::ifstream in(sys / "data" / "system" / "device_role");
    std::string role;
    std::getline(in, role);
    Require(role == "club.room", "device_role");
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
