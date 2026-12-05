#include "oobe.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ctime>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll_bind.hpp"
#include "plna/harden/owner_pin.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

int RunCmd(std::vector<std::string> argv) {
  if (argv.empty()) return 127;
  const pid_t pid = ::fork();
  if (pid < 0) return 127;
  if (pid == 0) {
    std::vector<char*> av;
    av.reserve(argv.size() + 1);
    for (auto& s : argv) av.push_back(s.data());
    av.push_back(nullptr);
    ::execv(av[0], av.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st)) return 127;
  return WEXITSTATUS(st);
}

std::string ReadDeviceRole(const fs::path& root) {
  std::ifstream in(root / "data" / "system" / "device_role");
  std::string role;
  std::getline(in, role);
  while (!role.empty() && (role.back() == '\n' || role.back() == '\r')) {
    role.pop_back();
  }
  return role;
}

}

bool NeedsOobe(const std::string& root) {
  plna::catalog::EnrollBind bind;
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  // Forged/unsigned enroll.json must not clear blank-device gate.
  const auto v = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!v.ok) return true;
  return !bind.present;
}

bool WriteLocale(const std::string& root, const std::string& lang,
                 std::string* error) {
  if (lang != "en" && lang != "ru" && lang != "be") {
    if (error) *error = "DENIED: lang must be en|ru|be";
    return false;
  }
  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec) {
    if (error) *error = "DENIED: cannot create data/system";
    return false;
  }
  json j{{"lang", lang}, {"source", "oobe"}};
  std::ofstream o(cell / "locale.json");
  if (!o) {
    if (error) *error = "DENIED: cannot write locale.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

std::vector<std::string> ListTrustedSsids(const std::string& root) {
  std::vector<std::string> out;
  const fs::path p = fs::path(root) / "data" / "system" / "wifi_profiles.json";
  if (!fs::exists(p)) return out;
  try {
    std::ifstream in(p);
    auto j = json::parse(in);
    if (j.contains("trusted") && j["trusted"].is_array()) {
      for (const auto& t : j["trusted"]) {
        const auto ssid = t.value("ssid", "");
        if (!ssid.empty()) out.push_back(ssid);
      }
    }
  } catch (...) {
    out.clear();
  }
  return out;
}

std::vector<WifiScanEntry> ScanWifiViaNetd(const std::string& root) {
  std::vector<WifiScanEntry> out;
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "netd.sock";
  if (!fs::exists(sock)) return out;
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) return out;
  plna::ipc::BackendRequest req;
  req.id = "oobe-wifi-scan";
  req.package = "os.plna.shell";
  req.method = "wifi_scan";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method,
                                              secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    return out;
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return out;
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok || !resp.body.contains("networks") ||
      !resp.body["networks"].is_array()) {
    return out;
  }
  for (const auto& n : resp.body["networks"]) {
    WifiScanEntry e;
    e.ssid = n.value("ssid", "");
    e.signal = n.value("signal", 0);
    e.security = n.value("security", "");
    if (!e.ssid.empty()) out.push_back(std::move(e));
  }
  return out;
}

bool PersistPreferredWifi(const std::string& root, const std::string& ssid,
                          std::string* error) {
  if (ssid.empty() || ssid.size() > 32 ||
      ssid.find('\n') != std::string::npos) {
    if (error) *error = "DENIED: invalid ssid";
    return false;
  }
  const fs::path p = fs::path(root) / "data" / "system" / "wifi_profiles.json";
  json j = json::object();
  if (fs::exists(p)) {
    try {
      std::ifstream in(p);
      j = json::parse(in);
    } catch (...) {
      j = json::object();
    }
  }
  if (!j.contains("trusted") || !j["trusted"].is_array()) {
    j["trusted"] = json::array();
  }
  j["preferred_ssid"] = ssid;
  j["active_ssid"] = ssid;
  j["link"] = "selected-pending";
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  std::ofstream o(p);
  if (!o) {
    if (error) *error = "DENIED: cannot write wifi_profiles";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

bool ClearPreferredWifi(const std::string& root, std::string* error) {
  const fs::path p = fs::path(root) / "data" / "system" / "wifi_profiles.json";
  json j = json::object();
  if (fs::exists(p)) {
    try {
      std::ifstream in(p);
      j = json::parse(in);
    } catch (...) {
      j = json::object();
    }
  }
  if (!j.contains("trusted") || !j["trusted"].is_array()) {
    j["trusted"] = json::array();
  }
  j["preferred_ssid"] = "";
  j["active_ssid"] = "";
  j["link"] = "offline";
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  std::ofstream o(p);
  if (!o) {
    if (error) *error = "DENIED: cannot write wifi_profiles";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

bool ConnectWifiViaNetd(const std::string& root, const std::string& ssid,
                        std::string* error) {
  // Mediated path: system shell → netd.sock wifi_connect_trusted (gateway hop).
  // No raw Wi-Fi from apps. Stub only with PLNA_OOBE_ALLOW_WIFI_STUB=1.
  if (ssid.empty() || ssid.find('\n') != std::string::npos) {
    if (error) *error = "DENIED: invalid ssid";
    return false;
  }
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "netd.sock";
  if (!fs::exists(sock)) {
    if (const char* e = std::getenv("PLNA_OOBE_ALLOW_WIFI_STUB")) {
      if (e[0] == '1' && e[1] == '\0') return StubConnectWifi(root, ssid, error);
    }
    if (error) *error = "DENIED: netd down";
    return false;
  }
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) {
    if (error) *error = "DENIED: netd connect failed";
    return false;
  }
  plna::ipc::BackendRequest req;
  req.id = "oobe-wifi";
  req.package = "os.plna.shell";
  req.method = "wifi_connect_trusted";
  req.body = {{"ssid", ssid}};
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method,
                                              secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    if (error) *error = "DENIED: netd write failed";
    return false;
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    if (error) *error = "DENIED: netd read failed";
    return false;
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) {
    if (error) {
      *error = (resp.error && !resp.error->empty())
                   ? ("DENIED: " + *resp.error)
                   : "DENIED: wifi_connect_trusted";
    }
    return false;
  }
  return true;
}

namespace {

bool CopyNofollowRegular(const fs::path& src, const fs::path& dst,
                         std::string* error) {
  std::error_code ec;
  if (fs::is_symlink(src, ec) || ec) {
    if (error) *error = "DENIED: source symlink";
    return false;
  }
  const int sfd = ::open(src.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (sfd < 0) {
    if (error) *error = "DENIED: open source";
    return false;
  }
  struct stat st {};
  if (::fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > 256 * 1024) {
    ::close(sfd);
    if (error) *error = "DENIED: source not regular";
    return false;
  }
  std::vector<char> buf(static_cast<size_t>(st.st_size));
  const ssize_t n = ::read(sfd, buf.data(), buf.size());
  ::close(sfd);
  if (n != static_cast<ssize_t>(buf.size())) {
    if (error) *error = "DENIED: read source";
    return false;
  }
  fs::create_directories(dst.parent_path(), ec);
  fs::remove(dst, ec);
  const int dfd =
      ::open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
             0600);
  if (dfd < 0) {
    if (error) *error = "DENIED: create dest";
    return false;
  }
  const ssize_t w = ::write(dfd, buf.data(), buf.size());
  ::close(dfd);
  if (w != static_cast<ssize_t>(buf.size())) {
    fs::remove(dst, ec);
    if (error) *error = "DENIED: write dest";
    return false;
  }
  return true;
}

void RollbackEnrollCell(const std::string& root) {
  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  for (const char* name :
       {"enroll.json", "device_role", "kiosk.json", "store_terminal.json",
        "hub.tls.crt", "hub.site.token"}) {
    fs::remove(cell / name, ec);
  }
}

}

bool InstallHubTlsCert(const std::string& root, const std::string& hub_store,
                       const std::string& profile_path, std::string* error) {
  bool has_pin = false;
  bool needs_hub = false;
  if (!profile_path.empty()) {
    try {
      std::ifstream in(profile_path);
      auto j = json::parse(in);
      if (j.contains("hub") && j["hub"].is_object()) {
        needs_hub = true;
        if (j["hub"].contains("tls_pin_sha256") &&
            j["hub"]["tls_pin_sha256"].is_string() &&
            j["hub"]["tls_pin_sha256"].get<std::string>().size() == 64) {
          has_pin = true;
        }
      }
    } catch (...) {
      if (error) *error = "DENIED: enroll profile corrupt";
      return false;
    }
  }

  fs::path src;
  if (const char* e = std::getenv("PLNA_HUB_TLS_CRT")) {
    if (*e) src = e;
  }
  if (src.empty() && !hub_store.empty()) {
    src = fs::path(hub_store) / "tls" / "hub.crt";
  }

  const bool have_src = !src.empty() && fs::exists(src);
  if (needs_hub && !has_pin && !have_src) {
    if (error) *error = "DENIED: hub TLS cert or tls_pin_sha256 required";
    return false;
  }
  if (!have_src) {
    // Pin-only enroll: ok without local cert file.
    return true;
  }

  const fs::path dst = fs::path(root) / "data" / "system" / "hub.tls.crt";
  if (!CopyNofollowRegular(src, dst, error)) return false;

  // Site LAN token for netd → hub GETs (required for every hub enroll).
  if (needs_hub) {
    if (hub_store.empty()) {
      if (error) *error = "DENIED: hub store required for site.token";
      return false;
    }
    const fs::path tok_src = fs::path(hub_store) / "site.token";
    if (!fs::exists(tok_src)) {
      if (error) *error = "DENIED: hub site.token missing";
      return false;
    }
    const fs::path tok_dst =
        fs::path(root) / "data" / "system" / "hub.site.token";
    if (!CopyNofollowRegular(tok_src, tok_dst, error)) return false;
    if (::chmod(tok_dst.c_str(), 0600) != 0) {
      if (error) *error = "DENIED: chmod hub.site.token";
      return false;
    }
  }
  return true;
}

// If drop JSON missing, try camerad decode_qr on data/system/oobe_qr.png.
bool TryConsumeCameradQr(const std::string& root, const std::string& enroll_path,
                         std::string* error) {
  if (fs::is_regular_file(enroll_path)) return true;
  const fs::path png = fs::path(root) / "data" / "system" / "oobe_qr.png";
  if (!fs::is_regular_file(png)) {
    if (error) *error = "DENIED: enroll drop and oobe_qr.png missing";
    return false;
  }
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "camerad.sock";
  if (!fs::exists(sock)) {
    if (error) *error = "DENIED: camerad down; drop enroll JSON manually";
    return false;
  }
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) {
    if (error) *error = "DENIED: camerad connect failed";
    return false;
  }
  plna::ipc::BackendRequest req;
  req.id = "oobe-qr";
  req.package = "os.plna.shell";
  req.method = "decode_qr";
  req.body = {{"png_path", png.string()}};
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method,
                                              secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    if (error) *error = "DENIED: camerad write failed";
    return false;
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    if (error) *error = "DENIED: camerad read failed";
    return false;
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) {
    if (error) {
      *error = (resp.error && !resp.error->empty()) ? ("DENIED: " + *resp.error)
                                                   : "DENIED: decode_qr";
    }
    return false;
  }
  std::string payload;
  if (resp.body.contains("texts") && resp.body["texts"].is_array() &&
      !resp.body["texts"].empty() && resp.body["texts"][0].is_string()) {
    payload = resp.body["texts"][0].get<std::string>();
  }
  if (payload.empty()) {
    if (error) *error = "DENIED: decode_qr empty";
    return false;
  }
  fs::create_directories(fs::path(enroll_path).parent_path());
  std::ofstream out(enroll_path);
  if (!out) {
    if (error) *error = "DENIED: cannot write enroll drop";
    return false;
  }
  out << payload;
  if (!payload.empty() && payload.back() != '\n') out << '\n';
  return true;
}

bool StubConnectWifi(const std::string& root, const std::string& ssid,
                     std::string* error) {
  if (ssid.empty() || ssid.find('\n') != std::string::npos) {
    if (error) *error = "DENIED: invalid ssid";
    return false;
  }
  auto trusted = ListTrustedSsids(root);
  bool found = false;
  for (const auto& s : trusted) {
    if (s == ssid) {
      found = true;
      break;
    }
  }
  if (!found) {
    if (error) *error = "DENIED: ssid not in trusted profiles";
    return false;
  }
  const fs::path cell = fs::path(root) / "data" / "system";
  fs::create_directories(cell);
  json trusted_arr = json::array();
  for (const auto& s : trusted) {
    trusted_arr.push_back({{"ssid", s}, {"priority", 100}, {"failover_cellular", true}});
  }
  json j{{"trusted", trusted_arr},
         {"active_ssid", ssid},
         {"link", "stub-wifi"}};
  std::ofstream o(cell / "wifi_profiles.json");
  if (!o) {
    if (error) *error = "DENIED: cannot write wifi_profiles.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

bool WriteKioskAfterEnroll(const std::string& root,
                           const std::string& device_role, std::string* error) {
  const fs::path cell = fs::path(root) / "data" / "system";
  fs::create_directories(cell);
  // Defaults match catalog kiosk_default=false (desktop + PIN-gated setup).
  json j{{"mode", "desktop"},
         {"allow_install", false},
         {"allow_settings", false},
         {"settings_gate", "owner_pin"},
         {"device_role", device_role},
         {"source", "oobe"}};
  if (device_role == "club.room") {
    j["mode"] = "kiosk";
    j["launcher_package"] = "com.plna.club.room";
  } else if (device_role == "retail.merchandiser") {
    j["mode"] = "kiosk";
    j["launcher_package"] = "com.plna.retail.planogram";
  } else if (device_role == "retail.pos" ||
             device_role == "retail.self_checkout" ||
             device_role == "home.zone" ||
             device_role == "hospitality.room" ||
             device_role == "education.lab") {
    j["mode"] = "kiosk";
  }
  // site.hub / club.controller / unknown → desktop (no forced launcher).
  std::ofstream o(cell / "kiosk.json");
  if (!o) {
    if (error) *error = "DENIED: cannot write kiosk.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

// Persist enrolled hub endpoint for plna-stored --mode terminal.
// Does not copy TLS bytes. Enroll apply should write
// {root}/data/system/hub.tls.crt when a hub certificate is provided
// (ADR-013). netd denies anonymous hub TLS without that file or
// signed hub.tls_pin_sha256.
bool WriteTerminalStoreConfig(const std::string& root, std::string* error) {
  const fs::path enroll_path =
      fs::path(root) / "data" / "system" / "enroll.json";
  if (!fs::is_regular_file(enroll_path)) {
    if (error) *error = "DENIED: enroll.json missing for store config";
    return false;
  }
  json enroll;
  try {
    std::ifstream in(enroll_path);
    enroll = json::parse(in);
  } catch (...) {
    if (error) *error = "DENIED: enroll.json corrupt";
    return false;
  }
  if (!enroll.contains("hub") || !enroll["hub"].is_object()) {
    // Optional: enroll without hub is valid for offline apply-only sites.
    return true;
  }
  const auto& hub = enroll["hub"];
  json cfg{{"mode", "terminal"},
           {"hub", hub},
           {"source", "oobe"}};
  const fs::path out =
      fs::path(root) / "data" / "system" / "store_terminal.json";
  std::ofstream o(out);
  if (!o) {
    if (error) *error = "DENIED: cannot write store_terminal.json";
    return false;
  }
  o << cfg.dump(2) << "\n";
  return true;
}

bool ResolveLauncherBinary(const std::string& root, const std::string& package_id,
                           std::string* out_bin, std::string* error) {
  if (!out_bin) {
    if (error) *error = "DENIED: out required";
    return false;
  }
  if (package_id.empty() || package_id.find('/') != std::string::npos ||
      package_id.find("..") != std::string::npos) {
    if (error) *error = "DENIED: invalid launcher package id";
    return false;
  }
  const fs::path reg =
      fs::path(root) / "data" / "system" / "packages" / (package_id + ".json");
  if (!fs::is_regular_file(reg)) {
    if (error) *error = "DENIED: launcher package not installed";
    return false;
  }
  json m;
  try {
    std::ifstream in(reg);
    m = json::parse(in);
  } catch (...) {
    if (error) *error = "DENIED: package manifest corrupt";
    return false;
  }
  const std::string entry = m.value("entry", "");
  if (entry.empty() || entry.find("..") != std::string::npos || entry[0] == '/') {
    if (error) *error = "DENIED: bad package entry";
    return false;
  }
  const fs::path rootfs =
      fs::path(root) / "apps" / package_id / "rootfs";
  const fs::path bin = rootfs / entry;
  std::error_code ec;
  const auto canon_root = fs::weakly_canonical(rootfs, ec);
  if (ec) {
    if (error) *error = "DENIED: launcher rootfs";
    return false;
  }
  const auto canon_bin = fs::weakly_canonical(bin, ec);
  if (ec) {
    if (error) *error = "DENIED: launcher path";
    return false;
  }
  const auto& rs = canon_root.string();
  const auto& bs = canon_bin.string();
  if (bs != rs && (bs.size() <= rs.size() || bs.compare(0, rs.size(), rs) != 0 ||
                   bs[rs.size()] != '/')) {
    if (error) *error = "DENIED: launcher path escape";
    return false;
  }
  if (!fs::is_regular_file(canon_bin)) {
    if (error) *error = "DENIED: launcher binary missing";
    return false;
  }
  *out_bin = canon_bin.string();
  return true;
}

bool ApplyEnrollFromFile(const std::string& root, const std::string& enroll_bin,
                         const std::string& profile_path,
                         const std::string& hub_pub_path,
                         const std::string& hub_store,
                         const std::string& packaged_bin, std::string* error) {
  if (!fs::exists(enroll_bin)) {
    if (error) *error = "DENIED: plna-enroll binary missing";
    return false;
  }
  if (!fs::exists(profile_path) || !fs::exists(hub_pub_path)) {
    if (error) *error = "DENIED: enroll profile or hub pub missing";
    return false;
  }

  {
    std::vector<std::string> verify = {enroll_bin, "verify", "--profile",
                                       profile_path, "--pub", hub_pub_path};
    const int vc = RunCmd(verify);
    if (vc != 0) {
      if (error) *error = "DENIED: enroll verify failed";
      return false;
    }
  }

  // Trust material before apply so a TLS denial cannot leave a half-enrolled
  // device that skips OOBE.
  if (!InstallHubTlsCert(root, hub_store, profile_path, error)) return false;

  std::vector<std::string> apply = {enroll_bin, "apply", "--root", root,
                                    "--profile", profile_path, "--pub",
                                    hub_pub_path};
  if (!hub_store.empty()) {
    apply.push_back("--hub-store");
    apply.push_back(hub_store);
  }
  if (!packaged_bin.empty()) {
    apply.push_back("--packaged");
    apply.push_back(packaged_bin);
  }
  const int ac = RunCmd(apply);
  if (ac != 0) {
    RollbackEnrollCell(root);
    if (error) *error = "DENIED: enroll apply failed";
    return false;
  }

  const auto role = ReadDeviceRole(root);
  if (role.empty()) {
    RollbackEnrollCell(root);
    if (error) *error = "DENIED: device_role missing after apply";
    return false;
  }
  if (!WriteKioskAfterEnroll(root, role, error)) {
    RollbackEnrollCell(root);
    return false;
  }
  if (!WriteTerminalStoreConfig(root, error)) {
    RollbackEnrollCell(root);
    return false;
  }
  return true;
}

int RunOobeTty(const std::string& root, const std::string& enroll_bin,
               const std::string& hub_pub, const std::string& hub_store,
               const std::string& packaged_bin,
               const std::string& securityd_bin) {
  std::cout << "\n\033[1;38;2;57;255;20mPLNA OOBE\033[0m — blank device (ADR-011)\n"
            << "Security by devopstem. Fail closed.\n\n";

  // 1) Language
  std::cout << "[1/4] Language\n  1) English (en)\n  2) Русский (ru)\n> ";
  std::string line;
  if (!std::getline(std::cin, line)) return 1;
  std::string lang = "en";
  if (line == "2" || line == "ru" || line == "RU") lang = "ru";
  std::string err;
  if (!WriteLocale(root, lang, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  std::cout << "  ok lang=" << lang << "\n\n";

  // 2) Network (trusted stub)
  auto ssids = ListTrustedSsids(root);
  std::cout << "[2/4] Network (trusted Wi-Fi stub via netd profiles)\n";
  for (size_t i = 0; i < ssids.size(); ++i) {
    std::cout << "  " << (i + 1) << ") " << ssids[i] << "\n";
  }
  std::cout << "> ";
  if (!std::getline(std::cin, line)) return 1;
  std::string ssid = ssids.empty() ? "PLNA-Store" : ssids[0];
  try {
    const size_t idx = static_cast<size_t>(std::stoul(line));
    if (idx >= 1 && idx <= ssids.size()) ssid = ssids[idx - 1];
  } catch (...) {
    if (!line.empty()) ssid = line;
  }
  if (!ConnectWifiViaNetd(root, ssid, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  std::cout << "  ok wifi=" << ssid << " (netd/trusted)\n\n";

  // 3) Enroll QR payload file (text from plna-enroll qr)
  std::cout << "[3/4] Enroll — path to signed profile JSON "
               "(from hub QR / plna-enroll qr)\n"
            << "  hub pub: " << (hub_pub.empty() ? "(required via --hub-pub)" : hub_pub)
            << "\n> ";
  if (!std::getline(std::cin, line)) return 1;
  if (line.empty() || hub_pub.empty()) {
    std::cerr << "DENIED: profile path and --hub-pub required\n";
    return 1;
  }
  if (!ApplyEnrollFromFile(root, enroll_bin, line, hub_pub, hub_store,
                           packaged_bin, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  if (!WriteTerminalStoreConfig(root, &err)) {
    std::cerr << err << "\n";
    return 1;
  }

  // 4) Owner PIN (required — fail closed)
  std::cout << "\n[4/4] Owner PIN (6..32 chars, not trivial)\n> ";
  if (!std::getline(std::cin, line)) return 1;
  const std::string pin = line;
  std::cout << "  confirm PIN\n> ";
  if (!std::getline(std::cin, line)) return 1;
  if (line != pin) {
    std::cerr << "DENIED: PIN mismatch\n";
    return 1;
  }
  (void)securityd_bin;
  {
    auto r = plna::harden::SetOwnerPin(root, pin);
    explicit_bzero(line.data(), line.size());
    explicit_bzero(const_cast<char*>(pin.data()), pin.size());
    if (!r.ok) {
      std::cerr << "DENIED: set-owner-pin failed: " << r.error << "\n";
      return 1;
    }
  }
  std::cout << "  enrolled + owner PIN set. Relaunch shell for kiosk.\n";
  return 0;
}

}
