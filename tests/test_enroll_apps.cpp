#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_apps.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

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

int main() {
  const char* enroll_bin = std::getenv("PLNA_ENROLL_BIN");
  const char* mkplna_bin = std::getenv("PLNA_MKPLNA_BIN");
  const char* packaged_bin = std::getenv("PLNA_PACKAGED_BIN");
  if (!enroll_bin || !mkplna_bin || !packaged_bin || !fs::exists(enroll_bin) ||
      !fs::exists(mkplna_bin) || !fs::exists(packaged_bin)) {
    std::cerr << "SKIP: enroll/mkplna/packaged bins not set\n";
    return 77;
  }

  plna::test::PrivateTmpDir tmpdir("plna-enroll-apps");
  const fs::path tmp = tmpdir.path;
  fs::create_directories(tmp / "content" / "app");
  {
    std::ofstream(tmp / "content" / "app" / "hello.txt") << "hi\n";
  }

  const fs::path keys = tmp / "keys";
  Require(Run(std::string(mkplna_bin) + " gen-keys --out " + keys.string()) ==
              0,
          "gen-keys");

  const fs::path pkg_name = "com.plna.demo.hello-0.1.0.plna";
  const fs::path hub = tmp / "hub";
  const fs::path pkg = hub / pkg_name;
  const fs::path man_in = tmp / "manifest.json.in";
  {
    std::ofstream o(man_in);
    o << R"({
  "plna_format": 1,
  "package": "com.plna.demo.hello",
  "version": "0.1.0",
  "version_code": 1,
  "sdk_min": 1,
  "sdk_target": 1,
  "runtime": "native",
  "entry": "/app/hello.txt",
  "publisher": "plna-store",
  "permissions": ["plna.permission.NOTIFY"],
  "filesystem_rules": [],
  "seccomp_profile": "PLNA_STRICT",
  "mac_type": "app_untrusted_t",
  "ipc_exports": [],
  "ipc_imports": []
})";
  }
  {
    std::ostringstream cmd;
    cmd << mkplna_bin << " build --content " << (tmp / "content")
        << " --manifest " << man_in << " --privkey " << (keys / "publisher.priv")
        << " --out " << pkg;
    Require(Run(cmd.str()) == 0, "mkplna build");
  }

  // Preferred pkgs/<name>, then legacy top-level hub-store/<name>.
  {
    const fs::path preferred = hub / "pkgs" / pkg_name;
    fs::create_directories(preferred);
    fs::copy(pkg, preferred,
             fs::copy_options::recursive | fs::copy_options::overwrite_existing);
    fs::path resolved_dir;
    auto pref = plna::catalog::ResolveHubPackageUrl(
        "plna://hub/pkgs/" + pkg_name.string(), hub, &resolved_dir);
    Require(pref.ok, pref.error.c_str());
    Require(resolved_dir.parent_path().filename() == "pkgs", "prefer pkgs/");
    fs::remove_all(hub / "pkgs");
    auto legacy = plna::catalog::ResolveHubPackageUrl(
        "plna://hub/pkgs/" + pkg_name.string(), hub, &resolved_dir);
    Require(legacy.ok, legacy.error.c_str());
    Require(resolved_dir.parent_path().filename() == "hub", "legacy top-level");
  }

  const auto sha =
      plna::crypto::Sha256HexFile((pkg / "content.sqfs").string());

  auto hub_kp = plna::crypto::GenerateEd25519KeyPair();
  const auto hub_priv = tmp / "hub.priv";
  const auto hub_pub = tmp / "hub.pub";
  Require(plna::crypto::WriteKeyPairPem(hub_kp, hub_priv.string(),
                                        hub_pub.string()),
          "hub keys");

  auto draft = plna::catalog::MakeEnrollDraft(
      "retail.merchandiser", "shop-1", "floor-1", "Floor 1", Now() + 86400);
  draft["nonce"] = std::string(32, 'a');
  draft["apps"] = nlohmann::json::array(
      {{{"id", "com.plna.demo.hello"},
        {"version", "0.1.0"},
        {"url", "plna://hub/pkgs/" + pkg_name.string()},
        {"sha256", sha},
        {"publisher", "plna-store"}}});
  draft["app_config"] = {{"com.plna.demo.hello", {{"mode", "audit"}}}};
  Require(plna::catalog::SignEnrollProfile(draft, hub_kp.private_key), "sign");

  const auto profile = tmp / "enroll.json";
  {
    std::ofstream o(profile);
    o << draft.dump(2);
  }

  const fs::path sys = tmp / "sys";
  fs::create_directories(sys / "plna" / "keys" / "publishers");
  fs::copy_file(keys / "publisher.pub",
                sys / "plna" / "keys" / "publishers" / "plna-store.pub");

  // Unit resolve
  plna::catalog::EnrollAppResolved resolved;
  auto rv = plna::catalog::ResolveEnrollApp(draft["apps"][0], hub, sys,
                                            &resolved);
  Require(rv.ok, rv.error.c_str());

  {
    std::ostringstream cmd;
    cmd << enroll_bin << " apply --root " << sys << " --profile " << profile
        << " --pub " << hub_pub << " --hub-store " << hub << " --packaged "
        << packaged_bin;
    Require(Run(cmd.str()) == 0, "apply+install");
  }
  Require(fs::exists(sys / "data" / "system" / "enroll.json"), "enroll.json");
  Require(fs::exists(sys / "data" / "app-images" / "com.plna.demo.hello.sqfs"),
          "sqfs installed");
  Require(fs::exists(sys / "data" / "apps" / "com.plna.demo.hello" /
                     "config.json"),
          "app config");

  // Bad hash must deny before install on a fresh sys2
  draft["apps"][0]["sha256"] = std::string(64, '0');
  Require(plna::catalog::SignEnrollProfile(draft, hub_kp.private_key),
          "resign bad hash");
  {
    std::ofstream o(profile);
    o << draft.dump(2);
  }
  const fs::path sys2 = tmp / "sys2";
  fs::create_directories(sys2 / "plna" / "keys" / "publishers");
  fs::copy_file(keys / "publisher.pub",
                sys2 / "plna" / "keys" / "publishers" / "plna-store.pub");
  {
    std::ostringstream cmd;
    cmd << enroll_bin << " apply --root " << sys2 << " --profile " << profile
        << " --pub " << hub_pub << " --hub-store " << hub << " --packaged "
        << packaged_bin << " >/dev/null 2>&1";
    Require(Run(cmd.str()) != 0, "bad sha256 must deny");
  }

  std::cout << "test_enroll_apps OK\n";
  return 0;
}
