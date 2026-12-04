#include "hub_claim.hpp"

#include "oobe.hpp"

#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ctime>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/harden/owner_pin.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

bool ValidHubName(const std::string& name) {
  if (name.size() < 2 || name.size() > 64) return false;
  for (unsigned char c : name) {
    if (c < 32 || c > 126) return false;
    if (c == '/' || c == '\\' || c == ':' || c == '\n') return false;
  }
  return true;
}

bool ValidLang(const std::string& lang) {
  return lang == "en" || lang == "ru";
}

bool WriteRaw0600(const fs::path& path, const std::vector<uint8_t>& data,
                  std::string* error) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  fs::remove(path, ec);
  const int fd =
      ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
             0600);
  if (fd < 0) {
    if (error) *error = "DENIED: cannot create hub key";
    return false;
  }
  const ssize_t n = ::write(fd, data.data(), data.size());
  if (::fchmod(fd, 0600) != 0) {
    ::close(fd);
    fs::remove(path, ec);
    if (error) *error = "DENIED: chmod hub key";
    return false;
  }
  ::close(fd);
  if (n != static_cast<ssize_t>(data.size())) {
    fs::remove(path, ec);
    if (error) *error = "DENIED: short hub key write";
    return false;
  }
  return true;
}

std::string ReadBoardProfile(const std::string& root) {
  if (const char* e = std::getenv("PLNA_BOARD_PROFILE")) {
    if (*e) return e;
  }
  const fs::path candidates[] = {
      fs::path(root) / "plna" / "board.json",
      fs::path(root) / "etc" / "plna" / "board.json",
      fs::path(root) / "data" / "system" / "board.json",
  };
  for (const auto& p : candidates) {
    if (!fs::is_regular_file(p)) continue;
    try {
      std::ifstream in(p);
      auto j = json::parse(in);
      const auto profile = j.value("profile", "");
      if (!profile.empty()) return profile;
      const auto board = j.value("board", "");
      if (board == "generic-pc-hub") return "site.hub";
    } catch (...) {
    }
  }
  return {};
}

}

bool IsHubPcBoard(const std::string& root) {
  const auto profile = ReadBoardProfile(root);
  return profile == "site.hub";
}

bool NeedsHubClaim(const std::string& root) {
  if (!IsHubPcBoard(root)) return false;
  return NeedsOobe(root);
}

bool NeedsTerminalOobe(const std::string& root) {
  if (IsHubPcBoard(root)) return false;
  return NeedsOobe(root);
}

bool ValidHubPassword(std::string_view pw, std::string* error) {
  // Align with owner_pin ValidPin max (32) and Hub OOBE field limit.
  if (pw.size() < 8 || pw.size() > 32) {
    if (error) *error = "DENIED: password must be 8..32 chars";
    return false;
  }
  bool lower = false, upper = false, digit = false, special = false;
  for (unsigned char c : pw) {
    if (c < 32 || c > 126) {
      if (error) *error = "DENIED: password printable ASCII only";
      return false;
    }
    if (c >= 'a' && c <= 'z') lower = true;
    else if (c >= 'A' && c <= 'Z') upper = true;
    else if (c >= '0' && c <= '9') digit = true;
    else special = true;
  }
  if (!lower || !upper || !digit || !special) {
    if (error) *error = "DENIED: need upper, lower, digit, and symbol";
    return false;
  }
  if (pw == "Password1!" || pw == "Passw0rd!" || pw == "Admin123!") {
    if (error) *error = "DENIED: password too common";
    return false;
  }
  return true;
}

bool CompleteHubClaim(const std::string& root, const HubClaimInput& in,
                      std::string* error) {
  if (!IsHubPcBoard(root)) {
    if (error) *error = "DENIED: hub claim only on PC site.hub board";
    return false;
  }
  // Fail closed: never overwrite an already-enrolled hub via claim API.
  if (!NeedsOobe(root)) {
    if (error) *error = "DENIED: hub already claimed";
    return false;
  }
  if (!ValidLang(in.lang)) {
    if (error) *error = "DENIED: lang must be en|ru";
    return false;
  }
  if (!ValidHubName(in.hub_name)) {
    if (error) *error = "DENIED: hub name 2..64 printable";
    return false;
  }
  if (!WriteLocale(root, in.lang, error)) return false;

  if (!in.wifi_ssid.empty()) {
    // Hub OOBE: remember preferred SSID (association may be pending).
    if (!PersistPreferredWifi(root, in.wifi_ssid, error)) return false;
  }

  if (!ValidHubPassword(in.owner_pin, error)) return false;
  auto pin = plna::harden::SetOwnerPin(root, in.owner_pin);
  if (!pin.ok) {
    if (error) *error = pin.error;
    return false;
  }

  plna::crypto::Ed25519KeyPair kp;
  try {
    kp = plna::crypto::GenerateEd25519KeyPair();
  } catch (...) {
    if (error) *error = "DENIED: Ed25519 keygen failed";
    return false;
  }
  if (kp.private_key.size() != 32 || kp.public_key.size() != 32) {
    if (error) *error = "DENIED: Ed25519 key size";
    return false;
  }

  const fs::path key_dir = fs::path(root) / "data" / "hub" / "keys";
  const fs::path priv = key_dir / "site-hub.seed";
  const fs::path pub = key_dir / "site-hub.pub";
  if (!WriteRaw0600(priv, kp.private_key, error)) return false;
  // Pub may be world-readable for mint tooling on the hub itself.
  {
    std::error_code ec;
    fs::remove(pub, ec);
    const int fd =
        ::open(pub.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
               0644);
    if (fd < 0) {
      if (error) *error = "DENIED: cannot write hub pub";
      return false;
    }
    const ssize_t n = ::write(fd, kp.public_key.data(), kp.public_key.size());
    ::close(fd);
    if (n != 32) {
      if (error) *error = "DENIED: short hub pub write";
      return false;
    }
  }

  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  auto draft = plna::catalog::MakeEnrollDraft(
      "site.hub", in.hub_name, "hub", in.hub_name, now + 10L * 365L * 24L * 3600L);
  draft["caps"] = json::array({"hub.site"});
  draft["hub_claim"] = true;
  draft["source"] = "hub_oobe";
  if (!plna::catalog::SignEnrollProfile(draft, kp.private_key)) {
    if (error) *error = "DENIED: cannot sign hub enroll";
    return false;
  }
  const auto v = plna::catalog::VerifyEnrollSigned(draft, kp.public_key, now);
  if (!v.ok) {
    if (error) *error = std::string("DENIED: ") + v.error;
    return false;
  }

  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  {
    std::ofstream o(cell / "enroll.hub.pub", std::ios::binary | std::ios::trunc);
    if (!o) {
      if (error) *error = "DENIED: enroll.hub.pub";
      return false;
    }
    o.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
  }
  {
    json persisted = draft;
    persisted["enrolled_at"] = now;
    std::ofstream o(cell / "enroll.json");
    if (!o) {
      if (error) *error = "DENIED: enroll.json";
      return false;
    }
    o << persisted.dump(2) << "\n";
  }
  {
    std::ofstream o(cell / "device_role");
    if (!o) {
      if (error) *error = "DENIED: device_role";
      return false;
    }
    o << "site.hub\n";
  }
  {
    json id{{"name", in.hub_name},
            {"role", "site.hub"},
            {"source", "hub_oobe"},
            {"priv", "data/hub/keys/site-hub.seed"}};
    std::ofstream o(cell / "hub_identity.json");
    if (!o) {
      if (error) *error = "DENIED: hub_identity.json";
      return false;
    }
    o << id.dump(2) << "\n";
  }
  if (!WriteKioskAfterEnroll(root, "site.hub", error)) return false;

  plna::catalog::EnrollBind bind;
  const auto check = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!check.ok || !bind.present || bind.device_role != "site.hub") {
    if (error) *error = "DENIED: hub claim verify failed";
    return false;
  }
  // Scrub key material from process memory after persist.
  if (!kp.private_key.empty()) {
    explicit_bzero(kp.private_key.data(), kp.private_key.size());
  }
  if (!kp.public_key.empty()) {
    explicit_bzero(kp.public_key.data(), kp.public_key.size());
  }
  return true;
}

}
