#include "hub_claim.hpp"

#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/harden/owner_pin.hpp"
#include "plna/harden/tpm.hpp"

#include "oobe.hpp"
#include "path_guard.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

bool ValidHubName(const std::string& name) {
  if (name.size() < 2 || name.size() > 64)
    return false;
  for (unsigned char c : name) {
    if (c < 32 || c > 126)
      return false;
    if (c == '/' || c == '\\' || c == ':' || c == '\n')
      return false;
  }
  return true;
}

bool ValidLang(const std::string& lang) {
  return lang == "en" || lang == "ru";
}

void ScrubKeyBytes(std::vector<uint8_t>* v) {
  if (!v || v->empty())
    return;
  explicit_bzero(v->data(), v->size());
  v->clear();
}

bool SafeHubPkgId(const std::string& id) {
  if (id.empty() || id.size() > 128 || id.find("..") != std::string::npos) {
    return false;
  }
  for (unsigned char c : id) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return false;
  }
  return true;
}

void ScrubOnePackage(const std::string& root, const std::string& id) {
  if (!SafeHubPkgId(id))
    return;
  RemoveUnderSysroot(root, fs::path("data") / "app-images" / (id + ".sqfs"));
  RemoveUnderSysroot(root, fs::path("data") / "system" / "packages" / (id + ".json"));
  RemoveAllUnderSysroot(root, fs::path("apps") / id);
  RemoveAllUnderSysroot(root, fs::path("data") / "apps" / id);
}

void ScrubSeedPackageList(const std::string& root, const json& arr) {
  if (!arr.is_array())
    return;
  for (const auto& p : arr) {
    if (!p.is_object())
      continue;
    ScrubOnePackage(root, p.value("id", ""));
  }
}

// Drop packaged installs listed in domain_seed before that file is removed.
void ScrubInstalledHubPackages(const std::string& root) {
  const fs::path seed = fs::path(root) / "data" / "system" / "domain_seed.json";
  std::error_code ec;
  if (fs::is_symlink(seed, ec) || !fs::is_regular_file(seed))
    return;
  json j;
  try {
    std::ifstream in(seed);
    j = json::parse(in);
  } catch (...) {
    return;
  }
  if (j.contains("hub_packages"))
    ScrubSeedPackageList(root, j["hub_packages"]);
  if (j.contains("store_packages"))
    ScrubSeedPackageList(root, j["store_packages"]);
}

// Wipe every installed package record under data/system/packages (Store + seed).
void ScrubAllInstalledPackages(const std::string& root) {
  ScrubInstalledHubPackages(root);
  std::error_code ec;
  const fs::path pkg_dir = fs::path(root) / "data" / "system" / "packages";
  if (!fs::is_directory(pkg_dir, ec) || fs::is_symlink(pkg_dir, ec))
    return;
  for (const auto& ent : fs::directory_iterator(pkg_dir, ec)) {
    if (ec)
      break;
    if (fs::is_symlink(ent.path(), ec))
      continue;
    if (!ent.is_regular_file(ec))
      continue;
    const auto name = ent.path().filename().string();
    if (name.size() < 6 || name.compare(name.size() - 5, 5, ".json") != 0) {
      continue;
    }
    ScrubOnePackage(root, name.substr(0, name.size() - 5));
  }
  const fs::path images = fs::path(root) / "data" / "app-images";
  if (!fs::is_directory(images, ec) || fs::is_symlink(images, ec))
    return;
  for (const auto& ent : fs::directory_iterator(images, ec)) {
    if (ec)
      break;
    if (fs::is_symlink(ent.path(), ec))
      continue;
    if (!ent.is_regular_file(ec))
      continue;
    const auto name = ent.path().filename().string();
    if (name.size() < 6 || name.compare(name.size() - 5, 5, ".sqfs") != 0) {
      continue;
    }
    ScrubOnePackage(root, name.substr(0, name.size() - 5));
  }
}

bool MustBeGone(const std::string& root,
                const fs::path& rel,
                std::string* error,
                const char* label) {
  fs::path cand;
  if (!JoinUnderSysroot(root, rel, &cand)) {
    if (error)
      *error = std::string("DENIED: wipe path: ") + label;
    return false;
  }
  if (!PathAbsent(cand)) {
    if (error)
      *error = std::string("DENIED: wipe incomplete: ") + label;
    return false;
  }
  return true;
}

// Undo mid-flight Hub claim so NeedsOobe stays true and UI can retry.
void RollbackHubClaimCell(const std::string& root) {
  ScrubInstalledHubPackages(root);
  for (const char* name : {"enroll.json",
                           "enroll.hub.pub",
                           "enroll.recovery.pub",
                           "device_role",
                           "kiosk.json",
                           "store_terminal.json",
                           "hub.tls.crt",
                           "hub.site.token",
                           "hub_identity.json",
                           "site_domain",
                           "domain_seed.json",
                           "owner_pin.json",
                           "owner_pin.salt",
                           "recovery_pin.json",
                           "recovery_pin.salt"}) {
    RemoveUnderSysroot(root, fs::path("data") / "system" / name);
  }
  RemoveUnderSysroot(root, fs::path("data") / "hub" / "keys" / "site-hub.seed");
  RemoveUnderSysroot(root, fs::path("data") / "hub" / "keys" / "site-hub.pub");
  RemoveUnderSysroot(root, fs::path("data") / "hub" / "keys" / "recovery.pub");
  RemoveAllUnderSysroot(root, fs::path("data") / "hub-store");
  // Mint list is claim-scoped — wipe enroll QR profiles on factory reset.
  RemoveAllUnderSysroot(root, fs::path("data") / "hub" / "enrolls");
}

// Full blank-device wipe (Hub Danger Zone / terminal factory reset). Fail closed.
bool WipeSiteCell(const std::string& root, std::string* error) {
  if (error)
    error->clear();
  ScrubAllInstalledPackages(root);

  for (const char* name : {"enroll.json",
                           "enroll.hub.pub",
                           "device_role",
                           "kiosk.json",
                           "store_terminal.json",
                           "hub.tls.crt",
                           "hub.site.token",
                           "hub_identity.json",
                           "site_domain",
                           "domain_seed.json",
                           "owner_pin.json",
                           "owner_pin.salt",
                           "recovery_pin.json",
                           "recovery_pin.salt",
                           "wifi_profiles.json",
                           "oobe_enroll.json",
                           "oobe_qr.png",
                           "locale.json",
                           "site_enroll_epoch.json",
                           "enroll_nonces.json",
                           "enroll.recovery.pub"}) {
    if (!RemoveUnderSysroot(root, fs::path("data") / "system" / name)) {
      if (error)
        *error = std::string("DENIED: wipe failed: ") + name;
      return false;
    }
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "system" / "qr")) {
    if (error)
      *error = "DENIED: wipe failed: qr";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "system" / "store-staging")) {
    if (error)
      *error = "DENIED: wipe failed: store-staging";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "system" / "sessions")) {
    if (error)
      *error = "DENIED: wipe failed: sessions";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "db" / "apps")) {
    if (error)
      *error = "DENIED: wipe failed: datad apps";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "hub" / "keys")) {
    if (error)
      *error = "DENIED: wipe failed: hub keys";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "hub-store")) {
    if (error)
      *error = "DENIED: wipe failed: hub-store";
    return false;
  }
  if (!RemoveAllUnderSysroot(root, fs::path("data") / "hub" / "enrolls")) {
    if (error)
      *error = "DENIED: wipe failed: enroll mints";
    return false;
  }
  for (const char* hub_leaf : {"site_enroll_epoch.json",
                               "site_enroll_epoch.floor",
                               "device_revoke.json",
                               "device_bindings.json",
                               "rooms.json",
                               "hub_key_rotate.json"}) {
    if (!RemoveUnderSysroot(root, fs::path("data") / "hub" / hub_leaf)) {
      if (error)
        *error = std::string("DENIED: wipe failed: ") + hub_leaf;
      return false;
    }
  }

  // Critical leftovers → DENIED (blank-device promise).
  if (!MustBeGone(root, fs::path("data") / "system" / "enroll.json", error, "enroll.json")) {
    return false;
  }
  if (!MustBeGone(root, fs::path("data") / "system" / "owner_pin.json", error, "owner_pin.json")) {
    return false;
  }
  if (!MustBeGone(
          root, fs::path("data") / "hub" / "keys" / "site-hub.seed", error, "site-hub.seed")) {
    return false;
  }
  if (!MustBeGone(
          root, fs::path("data") / "system" / "wifi_profiles.json", error, "wifi_profiles.json")) {
    return false;
  }
  return true;
}

bool WriteRaw0600(const fs::path& path, const std::vector<uint8_t>& data, std::string* error) {
  std::error_code ec;
  // O_NOFOLLOW covers only the leaf; refuse symlink parents.
  for (fs::path p = path.parent_path(); !p.empty() && p != p.root_path(); p = p.parent_path()) {
    if (fs::is_symlink(p, ec)) {
      if (error)
        *error = "DENIED: hub key path is a symlink";
      return false;
    }
  }
  fs::create_directories(path.parent_path(), ec);
  if (fs::is_symlink(path.parent_path(), ec) || fs::is_symlink(path, ec)) {
    if (error)
      *error = "DENIED: hub key path is a symlink";
    return false;
  }
  fs::remove(path, ec);
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    if (error)
      *error = "DENIED: cannot create hub key";
    return false;
  }
  const ssize_t n = ::write(fd, data.data(), data.size());
  if (::fchmod(fd, 0600) != 0) {
    ::close(fd);
    fs::remove(path, ec);
    if (error)
      *error = "DENIED: chmod hub key";
    return false;
  }
  ::close(fd);
  if (n != static_cast<ssize_t>(data.size())) {
    fs::remove(path, ec);
    if (error)
      *error = "DENIED: short hub key write";
    return false;
  }
  return true;
}

std::string ReadBoardProfile(const std::string& root) {
  if (const char* e = std::getenv("PLNA_BOARD_PROFILE")) {
    if (*e)
      return e;
  }
  const fs::path candidates[] = {
      fs::path(root) / "plna" / "board.json",
      fs::path(root) / "etc" / "plna" / "board.json",
      fs::path(root) / "data" / "system" / "board.json",
  };
  for (const auto& p : candidates) {
    if (!fs::is_regular_file(p))
      continue;
    try {
      std::ifstream in(p);
      auto j = json::parse(in);
      const auto profile = j.value("profile", "");
      if (!profile.empty())
        return profile;
      const auto board = j.value("board", "");
      if (board == "generic-pc-hub")
        return "site.hub";
    } catch (...) {
    }
  }
  return {};
}

}  // namespace

bool IsHubPcBoard(const std::string& root) {
  const auto profile = ReadBoardProfile(root);
  return profile == "site.hub";
}

bool NeedsHubClaim(const std::string& root) {
  if (!IsHubPcBoard(root))
    return false;
  return NeedsOobe(root);
}

bool NeedsTerminalOobe(const std::string& root) {
  if (IsHubPcBoard(root))
    return false;
  return NeedsOobe(root);
}

bool ValidHubPassword(std::string_view pw, std::string* error) {
  // Align with owner_pin ValidPin max (32) and Hub OOBE field limit.
  if (pw.size() < 8 || pw.size() > 32) {
    if (error)
      *error = "DENIED: password must be 8..32 chars";
    return false;
  }
  bool lower = false, upper = false, digit = false, special = false;
  for (unsigned char c : pw) {
    if (c < 32 || c > 126) {
      if (error)
        *error = "DENIED: password printable ASCII only";
      return false;
    }
    if (c >= 'a' && c <= 'z')
      lower = true;
    else if (c >= 'A' && c <= 'Z')
      upper = true;
    else if (c >= '0' && c <= '9')
      digit = true;
    else
      special = true;
  }
  if (!lower || !upper || !digit || !special) {
    if (error)
      *error = "DENIED: need upper, lower, digit, and symbol";
    return false;
  }
  if (pw == "Password1!" || pw == "Passw0rd!" || pw == "Admin123!") {
    if (error)
      *error = "DENIED: password too common";
    return false;
  }
  return true;
}

bool FactoryResetHub(const std::string& root, std::string_view owner_pin, std::string* error) {
  // Hub or terminal: owner PIN then full site-cell wipe (blank-device promise).
  auto chk = plna::harden::CheckOwnerPin(root, owner_pin);
  if (!chk.ok) {
    if (error)
      *error = chk.error.empty() ? "DENIED: owner PIN" : chk.error;
    return false;
  }
  return WipeSiteCell(root, error);
}

bool CompleteHubClaim(const std::string& root,
                      const HubClaimInput& in,
                      std::string* error,
                      std::vector<std::string>* recovery_shares_out) {
  if (recovery_shares_out)
    recovery_shares_out->clear();
  if (!IsHubPcBoard(root)) {
    if (error)
      *error = "DENIED: hub claim only on PC site.hub board";
    return false;
  }
  // Fail closed: never overwrite an already-enrolled hub via claim API.
  if (!NeedsOobe(root)) {
    if (error)
      *error = "DENIED: hub already claimed";
    return false;
  }
  if (!ValidLang(in.lang)) {
    if (error)
      *error = "DENIED: lang must be en|ru";
    return false;
  }
  if (!ValidHubName(in.hub_name)) {
    if (error)
      *error = "DENIED: hub name 2..64 printable";
    return false;
  }
  // Hub claim is always site.hub; domain selects the vertical seed profile.
  static const char* kDomains[] = {"game_club",
                                   "retail",
                                   "smart_home",
                                   "retail_sco",
                                   "hospitality",
                                   "education",
                                   "logistics",
                                   "enterprise_kiosk"};
  bool domain_ok = false;
  for (const char* d : kDomains) {
    if (in.domain == d) {
      domain_ok = true;
      break;
    }
  }
  if (!domain_ok) {
    if (error)
      *error = "DENIED: unknown domain";
    return false;
  }
  if (!WriteLocale(root, in.lang, error))
    return false;

  if (!in.wifi_ssid.empty()) {
    if (!PersistPreferredWifi(root, in.wifi_ssid, error))
      return false;
  }

  if (!ValidHubPassword(in.owner_pin, error))
    return false;

  bool progressed = false;
  std::vector<std::string> recovery_shares;
  auto scrub_shares = [&]() {
    for (auto& s : recovery_shares) {
      if (!s.empty()) {
        explicit_bzero(s.data(), s.size());
        s.clear();
      }
    }
    recovery_shares.clear();
  };
  auto fail = [&](const std::string& msg) -> bool {
    scrub_shares();
    if (error)
      *error = msg;
    if (progressed)
      RollbackHubClaimCell(root);
    return false;
  };

  auto pin = plna::harden::SetOwnerPin(root, in.owner_pin);
  if (!pin.ok) {
    if (error)
      *error = pin.error;
    return false;
  }
  progressed = true;

  auto rec = plna::harden::MintRecoveryShares(root, &recovery_shares);
  if (!rec.ok) {
    return fail(rec.error.empty() ? "DENIED: recovery mint" : rec.error);
  }
  if (recovery_shares.size() != static_cast<size_t>(plna::harden::kRecoveryShareCount)) {
    for (auto& s : recovery_shares) {
      if (!s.empty()) {
        explicit_bzero(s.data(), s.size());
        s.clear();
      }
    }
    return fail("DENIED: recovery share count");
  }

  plna::crypto::Ed25519KeyPair kp;
  try {
    kp = plna::crypto::GenerateEd25519KeyPair();
  } catch (...) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    return fail("DENIED: Ed25519 keygen failed");
  }
  if (kp.private_key.size() != 32 || kp.public_key.size() != 32) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    return fail("DENIED: Ed25519 key size");
  }

  const fs::path key_dir = fs::path(root) / "data" / "hub" / "keys";
  const fs::path priv = key_dir / "site-hub.seed";
  const fs::path pub = key_dir / "site-hub.pub";
  if (!WriteRaw0600(priv, kp.private_key, error)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    scrub_shares();
    RollbackHubClaimCell(root);
    return false;
  }
  // Seal site-hub seed: HW NV when available; stub otherwise (trust_level honest).
  {
    std::string seal_err;
    if (!plna::harden::TpmSeal(root, "site-hub", kp.private_key, seal_err)) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      scrub_shares();
      RollbackHubClaimCell(root);
      return fail(std::string("DENIED: site-hub seal: ") + seal_err);
    }
    // HW-ROOT: shred plaintext seed after successful hardware seal (unseal-only load).
    const auto tpm = plna::harden::ProbeTpm(root);
    if (tpm.hardware_seal) {
      std::vector<uint8_t> zeros(kp.private_key.size(), 0);
      (void)WriteRaw0600(priv, zeros, nullptr);
      std::error_code rm_ec;
      fs::remove(priv, rm_ec);
      if (fs::exists(priv)) {
        ScrubKeyBytes(&kp.private_key);
        ScrubKeyBytes(&kp.public_key);
        scrub_shares();
        RollbackHubClaimCell(root);
        return fail("DENIED: shred site-hub.seed");
      }
    }
  }
  {
    std::error_code ec;
    fs::remove(pub, ec);
    const int fd = ::open(pub.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: cannot write hub pub");
    }
    const ssize_t n = ::write(fd, kp.public_key.data(), kp.public_key.size());
    ::close(fd);
    if (n != 32) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: short hub pub write");
    }
  }

  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  auto draft = plna::catalog::MakeEnrollDraft(
      "site.hub", in.hub_name, "hub", in.hub_name, now + 10L * 365L * 24L * 3600L);
  draft["domain"] = in.domain;
  draft["persist"] =
      json::array({"lang", "theme", "site_id", "scope", "device_role", "room_name", "domain"});
  draft["caps"] = json::array({"hub.site"});
  draft["hub_claim"] = true;
  draft["source"] = "hub_oobe";
  if (!plna::catalog::SignEnrollProfile(draft, kp.private_key)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    return fail("DENIED: cannot sign hub enroll");
  }
  const auto v = plna::catalog::VerifyEnrollSigned(draft, kp.public_key, now);
  if (!v.ok) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    return fail(std::string("DENIED: ") + v.error);
  }

  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  {
    std::ofstream o(cell / "enroll.hub.pub", std::ios::binary | std::ios::trunc);
    if (!o) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: enroll.hub.pub");
    }
    o.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
  }
  {
    json persisted = draft;
    persisted["enrolled_at"] = now;
    std::ofstream o(cell / "enroll.json");
    if (!o) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: enroll.json");
    }
    o << persisted.dump(2) << "\n";
  }
  {
    std::ofstream o(cell / "device_role");
    if (!o) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: device_role");
    }
    o << "site.hub\n";
  }
  {
    json id{{"name", in.hub_name},
            {"role", "site.hub"},
            {"domain", in.domain},
            {"source", "hub_oobe"},
            {"priv", "data/hub/keys/site-hub.seed"}};
    std::ofstream o(cell / "hub_identity.json");
    if (!o) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: hub_identity.json");
    }
    o << id.dump(2) << "\n";
  }
  {
    std::ofstream o(cell / "site_domain");
    if (!o) {
      ScrubKeyBytes(&kp.private_key);
      ScrubKeyBytes(&kp.public_key);
      return fail("DENIED: site_domain");
    }
    o << in.domain << "\n";
  }
  if (!WriteDomainSeedAfterHubClaim(root, in.domain, error)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    RollbackHubClaimCell(root);
    return false;
  }
  if (!WriteKioskAfterEnroll(root, "site.hub", error, in.domain)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    RollbackHubClaimCell(root);
    return false;
  }
  if (!InitHubStoreAfterClaim(root, in.hub_name, in.domain, kp.private_key, error)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    RollbackHubClaimCell(root);
    return false;
  }
  // Ingest local .plna and packaged-install required hub packages before the
  // hub private seed is scrubbed. Missing seed dir is a no-op.
  if (!ApplyHubDomainPackages(root, in.seed_packages_dir, in.packaged_bin, kp.private_key, error)) {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    RollbackHubClaimCell(root);
    return false;
  }

  plna::catalog::EnrollBind bind;
  const auto check = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!check.ok || !bind.present || bind.device_role != "site.hub") {
    ScrubKeyBytes(&kp.private_key);
    ScrubKeyBytes(&kp.public_key);
    return fail("DENIED: hub claim verify failed");
  }
  ScrubKeyBytes(&kp.private_key);
  ScrubKeyBytes(&kp.public_key);
  if (recovery_shares_out) {
    *recovery_shares_out = std::move(recovery_shares);
  } else {
    for (auto& s : recovery_shares) {
      if (!s.empty()) {
        explicit_bzero(s.data(), s.size());
        s.clear();
      }
    }
  }
  return true;
}

}  // namespace plna::shell
