#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <vector>

#include "hub_claim.hpp"
#include "hub_home_wl.hpp"
#include "plna/catalog/enroll_apps.hpp"
#include "plna/crypto/ed25519.hpp"
#include "test_tmpdir.hpp"

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

static int Run(const std::string& cmd) {
  const int rc = std::system(cmd.c_str());
  if (rc == -1 || !WIFEXITED(rc)) return 127;
  return WEXITSTATUS(rc);
}

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

static void WriteBoard(const fs::path& root) {
  fs::create_directories(root / "plna");
  fs::create_directories(root / "data" / "system");
  std::ofstream o(root / "plna" / "board.json");
  o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
}

int main() {
  const char* mkplna_bin = std::getenv("PLNA_MKPLNA_BIN");
  const char* packaged_bin = std::getenv("PLNA_PACKAGED_BIN");
  if (!mkplna_bin || !packaged_bin || !fs::exists(mkplna_bin) ||
      !fs::exists(packaged_bin)) {
    std::cerr << "SKIP: mkplna/packaged bins not set\n";
    return 77;
  }

  plna::test::PrivateTmpDir tmpdir("plna-hub-claim-seed");
  const fs::path tmp = tmpdir.path;
  fs::create_directories(tmp / "content" / "app");
  {
    std::ofstream(tmp / "content" / "app" / "hello.txt") << "hub\n";
  }

  const fs::path keys = tmp / "keys";
  Require(Run(std::string(mkplna_bin) + " gen-keys --out " + keys.string()) == 0,
          "gen-keys");

  const std::string pkg_id = "com.plna.hub.dashboard";
  const std::string room_id = "com.plna.club.room";
  const std::string pkg_ver = "0.1.0";
  const fs::path pkg_name = pkg_id + "-" + pkg_ver + ".plna";
  const fs::path room_name = room_id + "-" + pkg_ver + ".plna";
  const fs::path seed = tmp / "seed-packages";
  fs::create_directories(seed);

  auto build_pkg = [&](const std::string& id, const fs::path& out) {
    const fs::path man_in = tmp / (id + ".manifest.json.in");
    {
      std::ofstream o(man_in);
      o << "{\n"
        << "  \"plna_format\": 1,\n"
        << "  \"package\": \"" << id << "\",\n"
        << "  \"version\": \"0.1.0\",\n"
        << "  \"version_code\": 1,\n"
        << "  \"sdk_min\": 1,\n"
        << "  \"sdk_target\": 1,\n"
        << "  \"runtime\": \"native\",\n"
        << "  \"entry\": \"/app/hello.txt\",\n"
        << "  \"publisher\": \"devopstem\",\n"
        << "  \"permissions\": [\"plna.permission.NOTIFY\"],\n"
        << "  \"filesystem_rules\": [],\n"
        << "  \"seccomp_profile\": \"PLNA_STRICT\",\n"
        << "  \"mac_type\": \"app_untrusted_t\",\n"
        << "  \"ipc_exports\": [],\n"
        << "  \"ipc_imports\": []\n"
        << "}";
    }
    std::ostringstream cmd;
    cmd << mkplna_bin << " build --content " << (tmp / "content")
        << " --manifest " << man_in << " --privkey " << (keys / "publisher.priv")
        << " --out " << out;
    Require(Run(cmd.str()) == 0, id.c_str());
    Require(fs::is_directory(out), "plna directory");
    Require(fs::is_regular_file(out / "content.sqfs"), "content.sqfs");
    Require(fs::is_regular_file(out / "manifest.json.sig"), "manifest sig");
  };
  build_pkg(pkg_id, seed / pkg_name);
  build_pkg(room_id, seed / room_name);

  const fs::path root = tmp / "sys";
  WriteBoard(root);
  fs::create_directories(root / "plna" / "keys" / "publishers");
  fs::copy_file(keys / "publisher.pub",
                root / "plna" / "keys" / "publishers" / "devopstem.pub");

  // Production: missing seed-packages is DENIED (no empty-seed escape).
  ::unsetenv("PLNA_ALLOW_EMPTY_HUB_SEED");
  {
    plna::shell::HubClaimInput bare;
    bare.lang = "en";
    bare.hub_name = "No Seed Hub";
    bare.owner_pin = "Secure9!";
    bare.domain = "game_club";
    bare.packaged_bin = packaged_bin;
    std::string bare_err;
    Require(!plna::shell::CompleteHubClaim(root.string(), bare, &bare_err),
            "missing seed-packages must fail closed");
    Require(bare_err.find("seed-packages") != std::string::npos,
            bare_err.c_str());
    Require(plna::shell::NeedsHubClaim(root.string()), "still blank without seed");
  }

  plna::shell::HubClaimInput in;
  in.lang = "en";
  in.hub_name = "Game Club Minsk";
  in.owner_pin = "Secure9!";
  in.domain = "game_club";
  in.seed_packages_dir = seed.string();
  in.packaged_bin = (tmp / "missing-packaged").string();
  std::string err;
  Require(!plna::shell::CompleteHubClaim(root.string(), in, &err),
          "missing packaged must fail closed");
  Require(err.find("packaged") != std::string::npos, err.c_str());
  Require(plna::shell::NeedsHubClaim(root.string()), "still needs claim");
  Require(!fs::is_regular_file(root / "data" / "system" / "enroll.json"),
          "failed install rolls back enroll");
  Require(!fs::exists(root / "data" / "hub-store"), "failed install drops store");
  Require(!fs::exists(root / "data" / "system" / "packages" / (pkg_id + ".json")),
          "failed install leaves no registry");

  in.packaged_bin = packaged_bin;
  in.owner_pin = "Secure9!";
  std::vector<std::string> recovery;
  Require(plna::shell::CompleteHubClaim(root.string(), in, &err, &recovery),
          err.c_str());
  Require(recovery.size() == 5, "recovery shares");
  Require(fs::is_regular_file(seed / room_name / "manifest.json"),
          "wishlist club.room staged");
  Require(fs::is_regular_file(root / "data" / "hub-store" / "pkgs" / room_name /
                              "manifest.json"),
          "wishlist club.room ingested");

  const fs::path store = root / "data" / "hub-store";
  const fs::path in_pkgs = store / "pkgs" / pkg_name;
  const fs::path in_top = store / pkg_name;
  Require(fs::is_regular_file(in_pkgs / "manifest.json"), "pkgs manifest");
  Require(fs::is_regular_file(in_pkgs / "content.sqfs"), "pkgs sqfs");
  Require(fs::is_regular_file(in_pkgs / "manifest.json.sig"), "pkgs manifest sig");
  Require(fs::is_regular_file(in_pkgs / "content.sqfs.sig"), "pkgs content sig");
  Require(fs::is_regular_file(in_top / "manifest.json"), "top-level manifest");
  Require(fs::is_regular_file(in_top / "content.sqfs"), "top-level sqfs");
  Require(fs::is_regular_file(store / "publishers" / "devopstem.pub"),
          "publisher mirror");
  Require(fs::file_size(store / "publishers" / "devopstem.pub") == 32,
          "publisher mirror size");
  Require(!fs::exists(store / "site-hub.seed"), "priv seed not in store");

  Require(fs::is_regular_file(root / "data" / "system" / "packages" /
                              (pkg_id + ".json")),
          "packaged registry");
  Require(fs::is_regular_file(root / "data" / "app-images" / (pkg_id + ".sqfs")),
          "packaged image");
  Require(fs::is_directory(root / "apps" / pkg_id / "rootfs"), "packaged rootfs");
  Require(fs::is_regular_file(root / "data" / "system" / "packages" /
                              (room_id + ".json")),
          "club.room registry");
  Require(fs::is_regular_file(root / "data" / "app-images" / (room_id + ".sqfs")),
          "club.room image");
  Require(fs::is_directory(root / "apps" / room_id / "rootfs"),
          "club.room rootfs");

  {
    std::ifstream in_idx(store / "index.json");
    nlohmann::json index;
    in_idx >> index;
    Require(index.value("plna_store_format", 0) == 1, "catalog format");
    bool found = false;
    for (const auto& e : index["packages"]) {
      if (e.value("id", "") == pkg_id && e.value("version", "") == pkg_ver) {
        found = true;
        Require(e.value("publisher", "") == "devopstem", "catalog publisher");
        Require(e.value("sha256_sqfs", "").size() == 64, "catalog sha256");
        Require(e.value("path", "") == "pkgs/" + pkg_name.string(),
                "catalog path");
      }
    }
    Require(found, "catalog lists dashboard");
  }
  {
    std::vector<uint8_t> pub;
    Require(plna::crypto::LoadPublicKeyRaw(
                (root / "data" / "hub" / "keys" / "site-hub.pub").string(), pub),
            "hub pub");
    Require(plna::crypto::VerifyFileDetached((store / "index.json").string(),
                                             (store / "index.json.sig").string(),
                                             pub),
            "catalog signature");
  }

  fs::path resolved;
  auto pref = plna::catalog::ResolveHubPackageUrl(
      "plna://hub/pkgs/" + pkg_name.string(), store, &resolved);
  Require(pref.ok, pref.error.c_str());
  Require(resolved.parent_path().filename() == "pkgs", "resolve prefers pkgs");

  fs::rename(in_pkgs, store / "pkgs" / (pkg_name.string() + ".aside"));
  auto legacy = plna::catalog::ResolveHubPackageUrl(
      "plna://hub/pkgs/" + pkg_name.string(), store, &resolved);
  Require(legacy.ok, legacy.error.c_str());
  Require(resolved.parent_path() == fs::weakly_canonical(store),
          "resolve legacy top-level");
  fs::rename(store / "pkgs" / (pkg_name.string() + ".aside"), in_pkgs);
  fs::remove_all(in_top);
  auto again = plna::catalog::ResolveHubPackageUrl(
      "plna://hub/pkgs/" + pkg_name.string(), store, &resolved);
  Require(again.ok, again.error.c_str());
  Require(resolved.parent_path().filename() == "pkgs", "resolve pkgs only");

  plna::shell::HubHomeUi home;
  plna::shell::HubHomeUiRefresh(&home, root.string());
  bool installed = false;
  bool pending = false;
  bool room = false;
  bool room_store = false;
  Require(home.apps.size() <= 12, "home stays within 12 rows");
  for (const auto& a : home.apps) {
    if (a.find(pkg_id) != std::string::npos &&
        a.find("pending") == std::string::npos &&
        a.find("store ·") == std::string::npos) {
      installed = true;
    }
    if (a == "pending · " + pkg_id) pending = true;
    if (a.find(room_id) != std::string::npos &&
        a.find("pending") == std::string::npos &&
        a.find("store ·") == std::string::npos) {
      room = true;
    }
    if (a == "store · " + room_id) room_store = true;
  }
  Require(installed, "home shows installed dashboard");
  Require(!pending, "home hides pending once installed");
  Require(room, "home shows installed club.room");
  Require(!room_store, "installed club.room is not a store row");

  std::cout << "test_hub_claim_seed OK\n";
  return 0;
}
