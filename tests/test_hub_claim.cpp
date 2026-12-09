#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

#include "hub_claim.hpp"
#include "hub_home_wl.hpp"
#include "oobe.hpp"
#include "plna/harden/owner_pin.hpp"
#include "test_tmpdir.hpp"

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

int main() {
  // Unit claim without factory seed blobs (production denies missing seed).
  ::setenv("PLNA_ALLOW_EMPTY_HUB_SEED", "1", 1);

  plna::test::PrivateTmpDir tmpdir("plna-hub-claim");
  const fs::path root = tmpdir.path;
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
  in.domain = "game_club";
  std::string err;
  std::vector<std::string> recovery;
  Require(plna::shell::CompleteHubClaim(root.string(), in, &err, &recovery),
          err.c_str());
  Require(recovery.size() == 5, "recovery 3-of-5 shares");
  Require(plna::harden::RecoverySecretConfigured(root.string()), "recovery hmac");
  {
    std::string master;
    Require(plna::harden::CombineRecoveryShares(root.string(),
                                                {recovery[0], recovery[2],
                                                 recovery[4]},
                                                &master)
                .ok,
            "shares combine + hmac");
  }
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
    std::ifstream in_dom(root / "data" / "system" / "site_domain");
    std::string dom;
    std::getline(in_dom, dom);
    Require(dom == "game_club", "site_domain");
  }
  {
    std::ifstream in_en(root / "data" / "system" / "enroll.json");
    nlohmann::json ej;
    in_en >> ej;
    Require(ej.value("domain", "") == "game_club", "enroll domain");
  }
  {
    std::ifstream in_seed(root / "data" / "system" / "domain_seed.json");
    nlohmann::json sj;
    in_seed >> sj;
    Require(sj.value("seed_profile", "") == "game_club.server", "domain seed");
    Require(sj.value("terminal_launcher", "") == "com.plna.club.room",
            "club room launcher");
  }
  {
    std::ifstream in_k(root / "data" / "system" / "kiosk.json");
    nlohmann::json kj;
    in_k >> kj;
    Require(kj.value("domain", "") == "game_club", "kiosk domain");
    Require(kj.value("seed_profile", "") == "game_club.server", "kiosk seed");
    Require(kj.value("allow_install", false) == true, "hub allow_install");
  }
  Require(fs::is_regular_file(root / "data" / "hub-store" / "site.token"),
          "site.token");
  Require(fs::is_regular_file(root / "data" / "system" / "hub.site.token"),
          "hub.site.token");
  Require(fs::is_regular_file(root / "data" / "hub-store" / "index.json"),
          "catalog index");
  Require(fs::is_regular_file(root / "data" / "hub-store" / "index.json.sig"),
          "catalog sig");
  {
    std::ifstream in_w(root / "data" / "hub-store" / "wishlist.json");
    nlohmann::json wj;
    in_w >> wj;
    Require(wj.contains("wanted") && wj["wanted"].is_array() &&
                wj["wanted"].size() >= 2,
            "wishlist has club packages");
  }
  Require(!fs::exists(root / "data" / "system" / "packages" /
                      "com.plna.hub.dashboard.json"),
          "claim without seed does not install");
  {
    plna::shell::HubHomeUi home;
    plna::shell::HubHomeUiRefresh(&home, root.string());
    Require(home.hub_name == "Game Club Minsk", "hub_name on Home refresh");
    Require(home.lang == "ru", "locale on Home refresh");
    bool pending = false;
    for (const auto& a : home.apps) {
      if (a == "pending · com.plna.hub.dashboard") pending = true;
    }
    Require(pending, "pending dashboard before install");
  }
  {
    // Launchpad friendly label from package title (not raw id only).
    fs::create_directories(root / "data" / "system" / "packages");
    {
      std::ofstream o(root / "data" / "system" / "packages" /
                      "com.plna.demo.app.json");
      o << R"({"package":"com.plna.demo.app","title":"Demo App","version":"1"})"
        << "\n";
    }
    plna::shell::HubHomeUi home;
    plna::shell::HubHomeUiRefresh(&home, root.string());
    Require(home.launch_items.size() == 1, "launch item from packages");
    Require(home.launch_items[0].package == "com.plna.demo.app",
            "launch package id");
    Require(home.launch_items[0].label == "Demo App", "friendly launch label");
    Require(!home.launch_items[0].initials.empty(), "launch initials");
    fs::remove_all(root / "data" / "system" / "packages");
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

  auto fresh_hub = [&]() {
    fs::remove_all(root);
    fs::create_directories(root / "plna");
    fs::create_directories(root / "data" / "system");
    std::ofstream o(root / "plna" / "board.json");
    o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
  };

  // Seed directory present but empty: required dashboard cannot install.
  {
    fresh_hub();
    fs::create_directories(root / "plna" / "seed-packages");
    plna::shell::HubClaimInput bad = in;
    bad.owner_pin = "Secure9!";
    Require(!plna::shell::CompleteHubClaim(root.string(), bad, &err),
            "empty seed dir must fail closed");
    Require(plna::shell::NeedsHubClaim(root.string()),
            "empty seed keeps claim");
    Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "empty seed rolls back enroll");
  }

  // Symlink .plna and a directory that is not a package both fail closed.
  {
    fresh_hub();
    const fs::path seed = root / "plna" / "seed-packages";
    fs::create_directories(seed);
    const fs::path outside = root / "outside-plna";
    fs::create_directories(outside);
    fs::create_symlink(outside, seed / "com.plna.hub.dashboard-0.1.0.plna");
    plna::shell::HubClaimInput bad = in;
    bad.owner_pin = "Secure9!";
    Require(!plna::shell::CompleteHubClaim(root.string(), bad, &err),
            "symlink seed package denied");
    Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "symlink seed rolls back");
  }
  {
    fresh_hub();
    fs::create_directories(root / "plna" / "seed-packages" /
                           "com.plna.hub.dashboard-0.1.0.plna");
    std::ofstream o(root / "plna" / "seed-packages" /
                    "com.plna.hub.dashboard-0.1.0.plna" / "manifest.json");
    o << "{}\n";
    plna::shell::HubClaimInput bad = in;
    bad.owner_pin = "Secure9!";
    Require(!plna::shell::CompleteHubClaim(root.string(), bad, &err),
            "incomplete .plna denied");
    Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "bad .plna rolls back");
    Require(!fs::exists(root / "data" / "system" / "packages" /
                        "com.plna.hub.dashboard.json"),
            "bad .plna does not install");
  }
  {
    // Factory Reset: wrong PIN DENIED; correct PIN clears claim cell.
    fresh_hub();
    std::vector<std::string> recovery;
    in.owner_pin = "Secure9!";
    Require(plna::shell::CompleteHubClaim(root.string(), in, &err, &recovery),
            err.c_str());
    Require(fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "claimed");
    Require(!plna::shell::FactoryResetHub(root.string(), "WrongPin9!", &err),
            "bad pin reset denied");
    Require(fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "still claimed after bad pin");
    fs::create_directories(root / "data" / "hub" / "enrolls");
    {
      std::ofstream o(root / "data" / "hub" / "enrolls" / "mint.json");
      o << "{}\n";
    }
    // Plant leftovers that must die with the blank-device matrix.
    fs::create_directories(root / "data" / "system" / "sessions" / "pc");
    {
      std::ofstream o(root / "data" / "system" / "sessions" / "pc" / "x.json");
      o << "{}\n";
    }
    fs::create_directories(root / "data" / "db" / "apps");
    {
      std::ofstream o(root / "data" / "db" / "apps" / "com.plna.x.sqlite");
      o << "x";
    }
    {
      std::ofstream o(root / "data" / "system" / "wifi_profiles.json");
      o << R"({"trusted":[{"ssid":"Evil","psk":"secret"}],"link":"wifi"})"
        << "\n";
    }
    fs::create_directories(root / "data" / "system" / "store-staging" / "evil.plna");
    {
      std::ofstream o(root / "data" / "system" / "store-staging" / "evil.plna" /
                      "manifest.json");
      o << "{}\n";
    }
    Require(plna::shell::FactoryResetHub(root.string(), "Secure9!", &err),
            err.c_str());
    Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
            "reset cleared enroll");
    Require(!fs::is_regular_file(root / "data" / "system" / "owner_pin.json"),
            "reset cleared owner pin");
    Require(!fs::exists(root / "data" / "hub" / "enrolls"),
            "reset wiped enroll mints");
    Require(!fs::exists(root / "data" / "hub" / "keys"),
            "reset wiped hub keys");
    Require(!fs::exists(root / "data" / "hub-store"),
            "reset wiped hub-store");
    Require(!fs::exists(root / "data" / "system" / "wifi_profiles.json"),
            "reset wiped wifi secrets");
    Require(!fs::exists(root / "data" / "system" / "sessions"),
            "reset wiped sessions");
    Require(!fs::exists(root / "data" / "db" / "apps"),
            "reset wiped datad apps");
    Require(!fs::exists(root / "data" / "system" / "store-staging"),
            "reset wiped store-staging");
    Require(plna::shell::NeedsHubClaim(root.string()), "needs claim after reset");
  }
  {
    // Devices panel data: hub role/keys + minted enrolls (fail-closed symlink).
    fresh_hub();
    in.owner_pin = "Secure9!";
    Require(plna::shell::CompleteHubClaim(root.string(), in, &err), err.c_str());
    plna::shell::HubHomeUi home;
    plna::shell::HubHomeUiRefresh(&home, root.string());
    Require(home.hub_role == "site.hub", "hub role from claim");
    Require(home.hub_keys_ok, "site-hub.pub present");
    Require(home.enroll_mints.empty(), "no mints yet");
    fs::create_directories(root / "data" / "hub" / "enrolls");
    {
      std::ofstream o(root / "data" / "hub" / "enrolls" /
                      "room-1-club.room.json");
      o << R"({"device_role":"club.room","scope":"room-1","exp":9999999999})"
        << "\n";
    }
    {
      // Symlink must be ignored (fail closed).
      std::error_code ec;
      fs::create_symlink(root / "data" / "hub" / "enrolls" /
                             "room-1-club.room.json",
                         root / "data" / "hub" / "enrolls" / "evil.json", ec);
    }
    plna::shell::HubHomeUiRefresh(&home, root.string());
    Require(home.enroll_mints.size() == 1, "one mint, symlink skipped");
    Require(home.enroll_mints[0].file == "room-1-club.room.json", "mint file");
    Require(home.enroll_mints[0].label.find("room-1") != std::string::npos,
            "mint label has scope");
  }
  std::cout << "test_hub_claim OK\n";
  return 0;
}
