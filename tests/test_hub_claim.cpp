#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unistd.h>

#include "hub_claim.hpp"
#include "oobe.hpp"
#include "plna/harden/owner_pin.hpp"

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  const fs::path root =
      fs::temp_directory_path() / ("plna-hub-claim-" + std::to_string(::getpid()));
  fs::remove_all(root);
  fs::create_directories(root / "plna");
  fs::create_directories(root / "data" / "system");

  // Without board profile → not a hub PC; terminal OOBE path.
  Require(!plna::shell::IsHubPcBoard(root.string()), "no board → not hub");
  Require(!plna::shell::NeedsHubClaim(root.string()), "no hub claim");
  Require(plna::shell::NeedsTerminalOobe(root.string()), "terminal blank");

  {
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
  }
  Require(plna::shell::IsHubPcBoard(root.string()), "site.hub board");
  Require(plna::shell::NeedsHubClaim(root.string()), "hub claim needed");
  Require(!plna::shell::NeedsTerminalOobe(root.string()),
          "no terminal OOBE on hub PC");

  // Tablet/panel profile must never take hub claim.
  {
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"phone-panel","profile":"club.room"})" << "\n";
  }
  Require(!plna::shell::IsHubPcBoard(root.string()), "club.room not hub PC");
  Require(plna::shell::NeedsTerminalOobe(root.string()), "tablet terminal OOBE");

  {
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
  }

  plna::shell::HubClaimInput in;
  in.lang = "ru";
  in.hub_name = "Game Club Minsk";
  in.owner_pin = "Secure9!";
  in.wifi_ssid.clear();
  std::string err;
  std::string recovery;
  Require(plna::shell::CompleteHubClaim(root.string(), in, &err, &recovery),
          err.c_str());
  Require(recovery.size() >= 16, "recovery plaintext");
  Require(plna::harden::RecoverySecretConfigured(root.string()), "recovery hmac");
  Require(plna::harden::CheckRecoverySecret(root.string(), recovery).ok,
          "recovery matches mint");
  Require(!plna::shell::NeedsHubClaim(root.string()), "claim clears blank");
  Require(!plna::shell::NeedsOobe(root.string()), "NeedsOobe clear");
  Require(plna::harden::OwnerPinConfigured(root.string()), "owner pin");
  Require(fs::is_regular_file(root / "data" / "hub" / "keys" / "site-hub.seed"),
          "seed");
  Require(fs::is_regular_file(root / "data" / "hub" / "keys" / "site-hub.pub"),
          "pub");
  {
    std::ifstream in_role(root / "data" / "system" / "device_role");
    std::string role;
    std::getline(in_role, role);
    Require(role == "site.hub", "device_role");
  }
  {
    // Re-claim while still board=site.hub must fail closed.
    plna::shell::HubClaimInput again = in;
    again.owner_pin = "Secure99!";
    Require(!plna::shell::CompleteHubClaim(root.string(), again, &err),
            "re-claim denied");
  }
  {
    // Terminal must still be refused if someone calls claim without board.
    fs::remove(root / "plna" / "board.json");
    plna::shell::HubClaimInput again = in;
    again.owner_pin = "Secure99!";
    Require(!plna::shell::CompleteHubClaim(root.string(), again, &err),
            "claim denied without hub board");
  }

  // Mid-flight failure must rollback so NeedsOobe stays true.
  {
    fs::remove_all(root);
    fs::create_directories(root / "plna");
    fs::create_directories(root / "data" / "system");
    {
      std::ofstream o(root / "plna" / "board.json");
      o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
    }
    // Block kiosk.json write → claim fails after enroll.json would have been written.
    fs::create_directories(root / "data" / "system" / "kiosk.json");
    plna::shell::HubClaimInput bad = in;
    bad.owner_pin = "Secure9!";
    Require(!plna::shell::CompleteHubClaim(root.string(), bad, &err),
            "claim fails when kiosk blocked");
    Require(plna::shell::NeedsHubClaim(root.string()),
            "rollback keeps NeedsHubClaim");
    Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "enroll.json rolled back");
    Require(!plna::harden::OwnerPinConfigured(root.string()),
            "owner pin rolled back");
  }

  {
    Require(plna::shell::PersistPreferredWifi(root.string(), "Cafe:Guest", &err),
            err.c_str());
    Require(plna::shell::ClearPreferredWifi(root.string(), &err), err.c_str());
  }

  fs::remove_all(root);
  std::cout << "test_hub_claim OK\n";
  return 0;
}
