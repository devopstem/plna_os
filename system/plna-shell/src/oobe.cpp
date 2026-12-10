#include "oobe.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll_bind.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/owner_pin.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"
#include "plna/manifest/manifest.hpp"

#include "path_guard.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

// Defined later — PersistPreferredWifi / ClearPreferredWifi use the jailed writer.
bool WriteTextNoFollow(const fs::path& path,
                       std::string_view jail,
                       const std::string& text,
                       std::string* error);

int RunCmd(std::vector<std::string> argv) {
  if (argv.empty())
    return 127;
  const pid_t pid = ::fork();
  if (pid < 0)
    return 127;
  if (pid == 0) {
    std::vector<char*> av;
    av.reserve(argv.size() + 1);
    for (auto& s : argv)
      av.push_back(s.data());
    av.push_back(nullptr);
    ::execv(av[0], av.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st))
    return 127;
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

}  // namespace

bool NeedsOobe(const std::string& root) {
  plna::catalog::EnrollBind bind;
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  // Forged/unsigned enroll.json must not clear blank-device gate.
  const auto v = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!v.ok)
    return true;
  return !bind.present;
}

bool WriteLocale(const std::string& root, const std::string& lang, std::string* error) {
  if (lang != "en" && lang != "ru" && lang != "be") {
    if (error)
      *error = "DENIED: lang must be en|ru|be";
    return false;
  }
  const fs::path cell = fs::path(root) / "data" / "system";
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec) {
    if (error)
      *error = "DENIED: cannot create data/system";
    return false;
  }
  json j{{"lang", lang}, {"source", "oobe"}};
  std::ofstream o(cell / "locale.json");
  if (!o) {
    if (error)
      *error = "DENIED: cannot write locale.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

std::vector<std::string> ListTrustedSsids(const std::string& root) {
  std::vector<std::string> out;
  const fs::path p = fs::path(root) / "data" / "system" / "wifi_profiles.json";
  if (!fs::exists(p))
    return out;
  try {
    std::ifstream in(p);
    auto j = json::parse(in);
    if (j.contains("trusted") && j["trusted"].is_array()) {
      for (const auto& t : j["trusted"]) {
        const auto ssid = t.value("ssid", "");
        if (!ssid.empty())
          out.push_back(ssid);
      }
    }
  } catch (...) {
    out.clear();
  }
  return out;
}

std::string WifiStatusViaNetd(const std::string& root) {
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "netd.sock";
  if (!fs::exists(sock))
    return "netd offline";
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0)
    return "netd offline";
  plna::ipc::BackendRequest req;
  req.id = "shell-wifi-status";
  req.package = "os.plna.shell";
  req.method = "wifi_status";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    return "netd offline";
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return "netd offline";
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok)
    return "netd error";
  const auto ssid = resp.body.value("active_ssid", resp.body.value("ssid", ""));
  const auto link = resp.body.value("link", resp.body.value("state", "up"));
  const auto wlan = resp.body.value("wlan_operstate", "");
  if (!ssid.empty()) {
    std::string line = std::string(link) + " · " + ssid;
    if (!wlan.empty() && wlan != "absent")
      line += " · " + wlan;
    return line;
  }
  if (!wlan.empty() && wlan != "absent") {
    return std::string("netd ") + link + " · wlan " + wlan;
  }
  return std::string("netd ") + link;
}

std::vector<WifiScanEntry> ScanWifiViaNetd(const std::string& root) {
  std::vector<WifiScanEntry> out;
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "netd.sock";
  if (!fs::exists(sock))
    return out;
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0)
    return out;
  plna::ipc::BackendRequest req;
  req.id = "oobe-wifi-scan";
  req.package = "os.plna.shell";
  req.method = "wifi_scan";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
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
  if (!resp.ok || !resp.body.contains("networks") || !resp.body["networks"].is_array()) {
    return out;
  }
  for (const auto& n : resp.body["networks"]) {
    WifiScanEntry e;
    e.ssid = n.value("ssid", "");
    e.signal = n.value("signal", 0);
    e.security = n.value("security", "");
    if (!e.ssid.empty())
      out.push_back(std::move(e));
  }
  return out;
}

bool PersistPreferredWifi(const std::string& root, const std::string& ssid, std::string* error) {
  if (ssid.empty() || ssid.size() > 32 || ssid.find('\n') != std::string::npos ||
      ssid.find('/') != std::string::npos || ssid.find('\\') != std::string::npos ||
      ssid.find("..") != std::string::npos) {
    if (error)
      *error = "DENIED: invalid ssid";
    return false;
  }
  for (unsigned char ch : ssid) {
    if (ch < 32 || ch > 126) {
      if (error)
        *error = "DENIED: invalid ssid";
      return false;
    }
  }
  fs::path cell;
  fs::path profiles;
  if (!JoinUnderSysroot(root, fs::path("data") / "system", &cell) ||
      !JoinUnderSysroot(root, fs::path("data") / "system" / "wifi_profiles.json", &profiles)) {
    if (error)
      *error = "DENIED: wifi_profiles path";
    return false;
  }
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec || !PathUnderSysroot(root, cell)) {
    if (error)
      *error = "DENIED: wifi_profiles path";
    return false;
  }

  json j = json::object();
  if (fs::is_regular_file(profiles, ec) && !fs::is_symlink(profiles, ec)) {
    try {
      std::ifstream in(profiles);
      j = json::parse(in);
    } catch (...) {
      j = json::object();
    }
  }
  if (!j.contains("trusted") || !j["trusted"].is_array()) {
    j["trusted"] = json::array();
  }
  bool in_trusted = false;
  for (const auto& t : j["trusted"]) {
    if (t.value("ssid", "") == ssid) {
      in_trusted = true;
      break;
    }
  }
  // Hub/terminal shell promotes a scanned SSID into the allowlist before netd
  // associate — apps still cannot invent SSIDs without NETWORK + this file.
  if (!in_trusted) {
    j["trusted"].push_back({{"ssid", ssid}, {"priority", 100}, {"failover_cellular", true}});
  }
  // Preferred only — do not claim active/link until netd associate succeeds.
  j["preferred_ssid"] = ssid;
  if (!j.contains("active_ssid"))
    j["active_ssid"] = "";
  if (!j.contains("link") || j.value("link", "") == "selected-pending") {
    j["link"] = "offline";
  }
  // Jailed writer (S2083): path built only via JoinUnderSysroot.
  return WriteTextNoFollow(profiles, root, j.dump(2) + "\n", error);
}

bool ClearPreferredWifi(const std::string& root, std::string* error) {
  // Prefer mediated netd wifi_forget so in-memory status matches the file.
  fs::path sock;
  if (JoinUnderSysroot(root, fs::path("run") / "plna-ipc" / "netd.sock", &sock) &&
      fs::exists(sock)) {
    const int fd = plna::ipc::ConnectUnix(sock.string());
    if (fd >= 0) {
      plna::ipc::BackendRequest req;
      req.id = "shell-wifi-forget";
      req.package = "os.plna.shell";
      req.method = "wifi_forget";
      req.body = json::object();
      const std::string secret = plna::ipc::DefaultIpcSecret();
      req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
      if (plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
        std::string raw;
        if (plna::ipc::ReadFrame(fd, raw)) {
          plna::ipc::CloseFd(fd);
          const auto resp = plna::ipc::ParseResponse(raw);
          if (resp.ok)
            return true;
          if (error) {
            *error = (resp.error && !resp.error->empty()) ? ("DENIED: " + *resp.error)
                                                          : "DENIED: wifi_forget";
          }
          return false;
        }
      }
      plna::ipc::CloseFd(fd);
    }
  }
  // netd offline — clear file only (fail closed on write via jail).
  fs::path cell;
  fs::path profiles;
  if (!JoinUnderSysroot(root, fs::path("data") / "system", &cell) ||
      !JoinUnderSysroot(root, fs::path("data") / "system" / "wifi_profiles.json", &profiles)) {
    if (error)
      *error = "DENIED: wifi_profiles path";
    return false;
  }
  std::error_code ec;
  fs::create_directories(cell, ec);
  json j = json::object();
  if (fs::is_regular_file(profiles, ec) && !fs::is_symlink(profiles, ec)) {
    try {
      std::ifstream in(profiles);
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
  return WriteTextNoFollow(profiles, root, j.dump(2) + "\n", error);
}

bool ConnectWifiViaNetd(const std::string& root, const std::string& ssid, std::string* error) {
  // Mediated path: system shell → netd.sock wifi_connect_trusted (gateway hop).
  // No raw Wi-Fi from apps. Stub only with PLNA_OOBE_ALLOW_WIFI_STUB=1.
  if (ssid.empty() || ssid.find('\n') != std::string::npos) {
    if (error)
      *error = "DENIED: invalid ssid";
    return false;
  }
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "netd.sock";
  if (!fs::exists(sock)) {
    if (const char* e = std::getenv("PLNA_OOBE_ALLOW_WIFI_STUB")) {
      if (e[0] == '1' && e[1] == '\0')
        return StubConnectWifi(root, ssid, error);
    }
    if (error)
      *error = "DENIED: netd down";
    return false;
  }
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) {
    if (error)
      *error = "DENIED: netd connect failed";
    return false;
  }
  plna::ipc::BackendRequest req;
  req.id = "oobe-wifi";
  req.package = "os.plna.shell";
  req.method = "wifi_connect_trusted";
  req.body = {{"ssid", ssid}};
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    if (error)
      *error = "DENIED: netd write failed";
    return false;
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    if (error)
      *error = "DENIED: netd read failed";
    return false;
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) {
    if (error) {
      *error = (resp.error && !resp.error->empty()) ? ("DENIED: " + *resp.error)
                                                    : "DENIED: wifi_connect_trusted";
    }
    return false;
  }
  return true;
}

namespace {

// Shared O_NOFOLLOW copy under jails. max_bytes caps payload size (fail closed).
bool CopyRegularNoFollow(const fs::path& src,
                         const fs::path& dst,
                         std::string_view src_jail,
                         std::string_view dst_jail,
                         off_t max_bytes,
                         std::string* error) {
  if (!PathUnderSysroot(src_jail, src) || !PathUnderSysroot(dst_jail, dst)) {
    if (error)
      *error = "DENIED: copy path outside jail";
    return false;
  }
  std::error_code ec;
  const fs::path src_c = fs::weakly_canonical(src, ec);
  if (ec || !PathUnderSysroot(src_jail, src_c)) {
    if (error)
      *error = "DENIED: source outside jail";
    return false;
  }
  const fs::path dst_parent = fs::weakly_canonical(dst.parent_path(), ec);
  if (ec || !PathUnderSysroot(dst_jail, dst_parent)) {
    if (error)
      *error = "DENIED: dest outside jail";
    return false;
  }
  const auto leaf = dst.filename().generic_string();
  if (leaf.empty() || leaf == "." || leaf == ".." || leaf.find("..") != std::string::npos) {
    if (error)
      *error = "DENIED: dest outside jail";
    return false;
  }
  const fs::path dst_c = dst_parent / leaf;
  if (!PathUnderSysroot(dst_jail, dst_c)) {
    if (error)
      *error = "DENIED: dest outside jail";
    return false;
  }
  if (fs::is_symlink(src_c, ec) || ec) {
    if (error)
      *error = "DENIED: source symlink";
    return false;
  }
  const int sfd = ::open(src_c.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (sfd < 0) {
    if (error)
      *error = "DENIED: open source";
    return false;
  }
  struct stat st{};
  if (::fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > max_bytes) {
    ::close(sfd);
    if (error)
      *error = "DENIED: source not regular";
    return false;
  }
  fs::create_directories(dst_parent, ec);
  if (ec) {
    ::close(sfd);
    if (error)
      *error = "DENIED: dest mkdir";
    return false;
  }
  if (fs::is_symlink(dst_c, ec)) {
    ::close(sfd);
    if (error)
      *error = "DENIED: dest symlink";
    return false;
  }
  fs::remove(dst_c, ec);
  const int dfd = ::open(dst_c.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (dfd < 0) {
    ::close(sfd);
    if (error)
      *error = "DENIED: create dest";
    return false;
  }
  char buf[1 << 16];
  off_t left = st.st_size;
  while (left > 0) {
    const size_t chunk =
        static_cast<size_t>(std::min<off_t>(left, static_cast<off_t>(sizeof(buf))));
    const ssize_t n = ::read(sfd, buf, chunk);
    if (n <= 0) {
      ::close(sfd);
      ::close(dfd);
      fs::remove(dst_c, ec);
      if (error)
        *error = "DENIED: read source";
      return false;
    }
    ssize_t woff = 0;
    while (woff < n) {
      const ssize_t w = ::write(dfd, buf + woff, static_cast<size_t>(n - woff));
      if (w < 0) {
        ::close(sfd);
        ::close(dfd);
        fs::remove(dst_c, ec);
        if (error)
          *error = "DENIED: write dest";
        return false;
      }
      woff += w;
    }
    left -= n;
  }
  ::close(sfd);
  if (::close(dfd) != 0) {
    fs::remove(dst_c, ec);
    if (error)
      *error = "DENIED: write dest";
    return false;
  }
  return true;
}

bool CopyNofollowRegular(const fs::path& src,
                         const fs::path& dst,
                         std::string_view src_jail,
                         std::string_view dst_jail,
                         std::string* error) {
  return CopyRegularNoFollow(src, dst, src_jail, dst_jail, 256 * 1024, error);
}

void RollbackEnrollCell(const std::string& root) {
  for (const char* name : {"enroll.json",
                           "enroll.hub.pub",
                           "device_role",
                           "kiosk.json",
                           "store_terminal.json",
                           "hub.tls.crt",
                           "hub.site.token"}) {
    RemoveUnderSysroot(root, fs::path("data") / "system" / name);
  }
}

}  // namespace

bool InstallHubTlsCert(const std::string& root,
                       const std::string& hub_store,
                       const std::string& profile_path,
                       std::string* error) {
  bool has_pin = false;
  bool needs_hub = false;
  if (!profile_path.empty()) {
    try {
      std::ifstream in(profile_path);
      auto j = json::parse(in);
      if (j.contains("hub") && j["hub"].is_object()) {
        needs_hub = true;
        if (j["hub"].contains("tls_pin_sha256") && j["hub"]["tls_pin_sha256"].is_string() &&
            j["hub"]["tls_pin_sha256"].get<std::string>().size() == 64) {
          has_pin = true;
        }
      }
    } catch (...) {
      if (error)
        *error = "DENIED: enroll profile corrupt";
      return false;
    }
  }

  fs::path src;
  if (const char* e = std::getenv("PLNA_HUB_TLS_CRT")) {
    if (*e)
      src = e;
  }
  if (src.empty() && !hub_store.empty()) {
    src = fs::path(hub_store) / "tls" / "hub.crt";
  }

  const bool have_src = !src.empty() && fs::exists(src);
  if (needs_hub && !has_pin && !have_src) {
    if (error)
      *error = "DENIED: hub TLS cert or tls_pin_sha256 required";
    return false;
  }
  if (!have_src) {
    // Pin-only enroll: ok without local cert file.
    return true;
  }

  const fs::path dst = fs::path(root) / "data" / "system" / "hub.tls.crt";
  const std::string src_jail = hub_store.empty() ? src.parent_path().string() : hub_store;
  if (!CopyNofollowRegular(src, dst, src_jail, root, error))
    return false;

  // Site LAN token for netd → hub GETs (required for every hub enroll).
  if (needs_hub) {
    if (hub_store.empty()) {
      if (error)
        *error = "DENIED: hub store required for site.token";
      return false;
    }
    const fs::path tok_src = fs::path(hub_store) / "site.token";
    if (!fs::exists(tok_src)) {
      if (error)
        *error = "DENIED: hub site.token missing";
      return false;
    }
    const fs::path tok_dst = fs::path(root) / "data" / "system" / "hub.site.token";
    if (!CopyNofollowRegular(tok_src, tok_dst, hub_store, root, error))
      return false;
    if (::chmod(tok_dst.c_str(), 0600) != 0) {
      if (error)
        *error = "DENIED: chmod hub.site.token";
      return false;
    }
  }
  return true;
}

// If drop JSON missing, try camerad decode_qr on data/system/oobe_qr.png.
bool TryConsumeCameradQr(const std::string& root,
                         const std::string& enroll_path,
                         std::string* error) {
  if (fs::is_regular_file(enroll_path))
    return true;
  const fs::path png = fs::path(root) / "data" / "system" / "oobe_qr.png";
  if (!fs::is_regular_file(png)) {
    if (error)
      *error = "DENIED: enroll drop and oobe_qr.png missing";
    return false;
  }
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "camerad.sock";
  if (!fs::exists(sock)) {
    if (error)
      *error = "DENIED: camerad down; drop enroll JSON manually";
    return false;
  }
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) {
    if (error)
      *error = "DENIED: camerad connect failed";
    return false;
  }
  plna::ipc::BackendRequest req;
  req.id = "oobe-qr";
  req.package = "os.plna.shell";
  req.method = "decode_qr";
  req.body = {{"png_path", png.string()}};
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    if (error)
      *error = "DENIED: camerad write failed";
    return false;
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    if (error)
      *error = "DENIED: camerad read failed";
    return false;
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) {
    if (error) {
      *error =
          (resp.error && !resp.error->empty()) ? ("DENIED: " + *resp.error) : "DENIED: decode_qr";
    }
    return false;
  }
  std::string payload;
  if (resp.body.contains("texts") && resp.body["texts"].is_array() && !resp.body["texts"].empty() &&
      resp.body["texts"][0].is_string()) {
    payload = resp.body["texts"][0].get<std::string>();
  }
  if (payload.empty()) {
    if (error)
      *error = "DENIED: decode_qr empty";
    return false;
  }
  fs::create_directories(fs::path(enroll_path).parent_path());
  std::ofstream out(enroll_path);
  if (!out) {
    if (error)
      *error = "DENIED: cannot write enroll drop";
    return false;
  }
  out << payload;
  if (!payload.empty() && payload.back() != '\n')
    out << '\n';
  return true;
}

bool StubConnectWifi(const std::string& root, const std::string& ssid, std::string* error) {
  if (ssid.empty() || ssid.find('\n') != std::string::npos) {
    if (error)
      *error = "DENIED: invalid ssid";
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
    if (error)
      *error = "DENIED: ssid not in trusted profiles";
    return false;
  }
  const fs::path cell = fs::path(root) / "data" / "system";
  fs::create_directories(cell);
  json trusted_arr = json::array();
  for (const auto& s : trusted) {
    trusted_arr.push_back({{"ssid", s}, {"priority", 100}, {"failover_cellular", true}});
  }
  json j{{"trusted", trusted_arr}, {"active_ssid", ssid}, {"link", "stub-wifi"}};
  std::ofstream o(cell / "wifi_profiles.json");
  if (!o) {
    if (error)
      *error = "DENIED: cannot write wifi_profiles.json";
    return false;
  }
  o << j.dump(2) << "\n";
  return true;
}

bool WriteDomainSeedAfterHubClaim(const std::string& root,
                                  std::string_view domain,
                                  std::string* error) {
  fs::path cell;
  if (!JoinUnderSysroot(root, fs::path("data") / "system", &cell)) {
    if (error)
      *error = "DENIED: domain seed cell escapes root";
    return false;
  }
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec || !PathUnderSysroot(root, cell)) {
    if (error)
      *error = "DENIED: domain seed mkdir";
    return false;
  }
  json seed{{"plna_domain_seed_format", 1},
            {"domain", std::string(domain)},
            {"role", "site.hub"},
            {"source", "hub_oobe"}};
  if (domain == "game_club") {
    seed["seed_profile"] = "game_club.server";
    seed["hub_packages"] = json::array(
        {json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}, {"required", true}}});
    seed["store_packages"] =
        json::array({json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}},
                     json{{"id", "com.plna.club.room"}, {"version", "0.1.0"}}});
    seed["terminal_default_role"] = "club.room";
    seed["terminal_launcher"] = "com.plna.club.room";
    seed["notes"] = "Session + IoT room packages enroll via Hub QR";
  } else if (domain == "retail" || domain == "retail_sco") {
    seed["seed_profile"] = "retail.server";
    seed["hub_packages"] = json::array(
        {json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}, {"required", true}}});
    seed["store_packages"] =
        json::array({json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}},
                     json{{"id", "com.plna.retail.planogram"}, {"version", "0.1.0"}}});
    seed["terminal_default_role"] = domain == "retail_sco" ? "retail.self_checkout" : "retail.pos";
    seed["terminal_launcher"] = "com.plna.retail.planogram";
    seed["notes"] = "POS / merchandiser terminals enroll via Hub QR";
  } else if (domain == "smart_home") {
    seed["seed_profile"] = "smart_home.server";
    seed["hub_packages"] = json::array(
        {json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}, {"required", true}}});
    seed["store_packages"] =
        json::array({json{{"id", "com.plna.hub.dashboard"}, {"version", "0.1.0"}}});
    seed["terminal_default_role"] = "home.zone";
    seed["terminal_launcher"] = "";
    seed["notes"] = "Zone panels enroll via Hub QR";
  } else {
    if (error)
      *error = "DENIED: no domain seed for vertical";
    return false;
  }
  fs::path out;
  if (!JoinUnderSysroot(root, fs::path("data") / "system" / "domain_seed.json", &out)) {
    if (error)
      *error = "DENIED: domain_seed path";
    return false;
  }
  fs::remove(out, ec);
  const std::string text = seed.dump(2) + "\n";
  const int fd = ::open(out.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    if (error)
      *error = "DENIED: cannot write domain_seed.json";
    return false;
  }
  const ssize_t n = ::write(fd, text.data(), text.size());
  ::close(fd);
  if (n != static_cast<ssize_t>(text.size())) {
    fs::remove(out, ec);
    if (error)
      *error = "DENIED: cannot write domain_seed.json";
    return false;
  }
  return true;
}

bool InitHubStoreAfterClaim(const std::string& root,
                            const std::string& site_id,
                            std::string_view domain,
                            std::span<const uint8_t> hub_priv_seed32,
                            std::string* error) {
  if (hub_priv_seed32.size() != 32) {
    if (error)
      *error = "DENIED: hub store needs 32-byte seed";
    return false;
  }
  if (site_id.empty()) {
    if (error)
      *error = "DENIED: hub store site_id";
    return false;
  }
  fs::path data, store, cell;
  if (!JoinUnderSysroot(root, "data", &data) ||
      !JoinUnderSysroot(root, fs::path("data") / "hub-store", &store) ||
      !JoinUnderSysroot(root, fs::path("data") / "system", &cell)) {
    if (error)
      *error = "DENIED: hub-store path escapes root";
    return false;
  }
  std::error_code ec;
  // Refuse symlink parents — O_NOFOLLOW only covers the final component.
  for (const auto& p : {data, store, cell, store / "pkgs", store / "tls", store / "publishers"}) {
    if (!PathUnderSysroot(root, p)) {
      if (error)
        *error = "DENIED: hub-store path escapes root";
      return false;
    }
    if (fs::is_symlink(p, ec)) {
      if (error)
        *error = "DENIED: hub-store path is a symlink";
      return false;
    }
  }
  for (const char* sub : {"pkgs", "tls", "publishers"}) {
    fs::path subdir;
    if (!JoinUnderSysroot(root, fs::path("data") / "hub-store" / sub, &subdir)) {
      if (error)
        *error = "DENIED: hub-store mkdir";
      return false;
    }
    fs::create_directories(subdir, ec);
    if (ec) {
      if (error)
        *error = "DENIED: hub-store mkdir";
      return false;
    }
    if (fs::is_symlink(subdir, ec) || fs::is_symlink(store, ec)) {
      if (error)
        *error = "DENIED: hub-store path is a symlink";
      return false;
    }
  }
  // Mint site.token (0600) — LAN catalog auth (ADR-013).
  {
    fs::path tok;
    if (!JoinUnderSysroot(root, fs::path("data") / "hub-store" / "site.token", &tok)) {
      if (error)
        *error = "DENIED: site.token path";
      return false;
    }
    fs::remove(tok, ec);
    unsigned char raw[32];
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || ::read(fd, raw, sizeof(raw)) != 32) {
      if (fd >= 0)
        ::close(fd);
      if (error)
        *error = "DENIED: site.token entropy";
      return false;
    }
    ::close(fd);
    static const char* hex = "0123456789abcdef";
    std::string token;
    token.resize(64);
    for (size_t i = 0; i < 32; ++i) {
      token[i * 2] = hex[raw[i] >> 4];
      token[i * 2 + 1] = hex[raw[i] & 0xf];
    }
    explicit_bzero(raw, sizeof(raw));
    const int tfd = ::open(tok.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tfd < 0) {
      if (error)
        *error = "DENIED: cannot create site.token";
      return false;
    }
    const ssize_t n = ::write(tfd, token.data(), token.size());
    ::close(tfd);
    if (n != 64) {
      if (error)
        *error = "DENIED: short site.token write";
      return false;
    }
    fs::create_directories(cell, ec);
    fs::path cell_tok;
    if (!JoinUnderSysroot(root, fs::path("data") / "system" / "hub.site.token", &cell_tok)) {
      if (error)
        *error = "DENIED: hub.site.token path";
      return false;
    }
    fs::remove(cell_tok, ec);
    const int cfd =
        ::open(cell_tok.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (cfd < 0) {
      if (error)
        *error = "DENIED: hub.site.token";
      return false;
    }
    const ssize_t cn = ::write(cfd, token.data(), token.size());
    ::close(cfd);
    explicit_bzero(token.data(), token.size());
    if (cn != 64) {
      if (error)
        *error = "DENIED: hub.site.token write";
      return false;
    }
  }
  // Empty signed catalog — packages filled when .plna are ingested.
  {
    json index{{"plna_store_format", 1},
               {"site_id", site_id},
               {"domain", std::string(domain)},
               {"packages", json::array()}};
    fs::path idx, sig;
    if (!JoinUnderSysroot(root, fs::path("data") / "hub-store" / "index.json", &idx) ||
        !JoinUnderSysroot(root, fs::path("data") / "hub-store" / "index.json.sig", &sig)) {
      if (error)
        *error = "DENIED: hub-store index path";
      return false;
    }
    fs::remove(idx, ec);
    const std::string text = index.dump(2) + "\n";
    const int ifd = ::open(idx.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (ifd < 0) {
      if (error)
        *error = "DENIED: hub-store index.json";
      return false;
    }
    const ssize_t wn = ::write(ifd, text.data(), text.size());
    ::close(ifd);
    if (wn != static_cast<ssize_t>(text.size())) {
      fs::remove(idx, ec);
      if (error)
        *error = "DENIED: hub-store index.json";
      return false;
    }
    if (!plna::crypto::SignFileDetached(idx.string(), sig.string(), hub_priv_seed32)) {
      if (error)
        *error = "DENIED: cannot sign hub catalog";
      return false;
    }
  }
  // Wishlist from domain_seed (wanted packages — not yet in catalog).
  {
    json wanted = json::array();
    fs::path seed_path;
    if (JoinUnderSysroot(root, fs::path("data") / "system" / "domain_seed.json", &seed_path) &&
        fs::is_regular_file(seed_path)) {
      try {
        std::ifstream in(seed_path);
        auto seed = json::parse(in);
        if (seed.contains("store_packages") && seed["store_packages"].is_array()) {
          wanted = seed["store_packages"];
        }
      } catch (...) {
        if (error)
          *error = "DENIED: domain_seed parse for wishlist";
        return false;
      }
    }
    json wish{{"plna_store_wishlist_format", 1},
              {"site_id", site_id},
              {"domain", std::string(domain)},
              {"wanted", std::move(wanted)}};
    fs::path wish_path;
    if (!JoinUnderSysroot(root, fs::path("data") / "hub-store" / "wishlist.json", &wish_path)) {
      if (error)
        *error = "DENIED: wishlist.json";
      return false;
    }
    fs::remove(wish_path, ec);
    const std::string wtext = wish.dump(2) + "\n";
    const int wfd =
        ::open(wish_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (wfd < 0) {
      if (error)
        *error = "DENIED: wishlist.json";
      return false;
    }
    const ssize_t wn = ::write(wfd, wtext.data(), wtext.size());
    ::close(wfd);
    if (wn != static_cast<ssize_t>(wtext.size())) {
      fs::remove(wish_path, ec);
      if (error)
        *error = "DENIED: wishlist.json";
      return false;
    }
  }
  return true;
}

namespace {

bool SafeToken(const std::string& s) {
  if (s.empty() || s.size() > 128 || s.find("..") != std::string::npos) {
    return false;
  }
  for (unsigned char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return false;
  }
  return true;
}

bool IsPlnaDirName(const std::string& name) {
  return name.size() >= 7 && name.ends_with(".plna") && SafeToken(name);
}

bool PathUnder(const fs::path& root, const fs::path& child, std::string* error, const char* what) {
  std::error_code ec;
  const auto base = fs::weakly_canonical(root, ec);
  if (ec) {
    if (error)
      *error = std::string("DENIED: ") + what + " canonical";
    return false;
  }
  const auto full = fs::weakly_canonical(child, ec);
  if (ec) {
    if (error)
      *error = std::string("DENIED: ") + what + " path";
    return false;
  }
  const auto b = base.string();
  const auto f = full.string();
  if (!(f == b || (f.size() > b.size() && f[b.size()] == '/' && f.compare(0, b.size(), b) == 0))) {
    if (error)
      *error = std::string("DENIED: ") + what + " escapes root";
    return false;
  }
  return true;
}

bool WriteTextNoFollow(const fs::path& path,
                       std::string_view jail,
                       const std::string& text,
                       std::string* error) {
  if (!PathUnderSysroot(jail, path)) {
    if (error)
      *error = "DENIED: write path outside jail";
    return false;
  }
  std::error_code ec;
  const fs::path parent = fs::weakly_canonical(path.parent_path(), ec);
  if (ec || !PathUnderSysroot(jail, parent)) {
    if (error)
      *error = "DENIED: write path outside jail";
    return false;
  }
  const fs::path safe = parent / path.filename();
  if (safe.filename().generic_string().find("..") != std::string::npos ||
      !PathUnderSysroot(jail, safe)) {
    if (error)
      *error = "DENIED: write path outside jail";
    return false;
  }
  if (fs::is_symlink(safe, ec)) {
    fs::remove(safe, ec);
    if (ec) {
      if (error)
        *error = "DENIED: catalog symlink";
      return false;
    }
  } else if (fs::exists(safe)) {
    fs::remove(safe, ec);
    if (ec) {
      if (error)
        *error = "DENIED: cannot replace catalog";
      return false;
    }
  }
  const int fd = ::open(safe.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    if (error)
      *error = "DENIED: hub-store index.json";
    return false;
  }
  size_t off = 0;
  while (off < text.size()) {
    const ssize_t w = ::write(fd, text.data() + off, text.size() - off);
    if (w < 0) {
      ::close(fd);
      fs::remove(safe, ec);
      if (error)
        *error = "DENIED: hub-store index.json";
      return false;
    }
    off += static_cast<size_t>(w);
  }
  if (::close(fd) != 0) {
    fs::remove(safe, ec);
    if (error)
      *error = "DENIED: hub-store index.json";
    return false;
  }
  return true;
}

bool CopyPackageFile(const fs::path& src,
                     const fs::path& dst,
                     std::string_view src_jail,
                     std::string_view dst_jail,
                     std::string* error) {
  return CopyRegularNoFollow(src, dst, src_jail, dst_jail, 512L * 1024L * 1024L, error);
}

bool PreparePkgDir(const fs::path& store, const fs::path& dest, std::string* error) {
  const auto name = dest.filename().string();
  if (!IsPlnaDirName(name)) {
    if (error)
      *error = "DENIED: package name";
    return false;
  }
  std::error_code ec;
  const auto store_c = fs::weakly_canonical(store, ec);
  if (ec || store_c.empty()) {
    if (error)
      *error = "DENIED: package parent";
    return false;
  }
  // Resolve dest → rel under store, then ONLY touch JoinUnderSysroot result.
  fs::path rel;
  {
    const auto parent = fs::weakly_canonical(dest.parent_path(), ec);
    if (ec) {
      if (error)
        *error = "DENIED: package parent";
      return false;
    }
    const fs::path candidate = parent / name;
    rel = fs::relative(candidate, store_c, ec);
    if (ec || rel.empty() || rel.is_absolute() ||
        rel.generic_string().find("..") != std::string::npos) {
      if (error)
        *error = "DENIED: package dest escapes store";
      return false;
    }
  }
  fs::path safe;
  if (!JoinUnderSysroot(store_c.string(), rel, &safe)) {
    if (error)
      *error = "DENIED: package dest escapes store";
    return false;
  }
  if (fs::is_symlink(safe, ec)) {
    if (error)
      *error = "DENIED: package dest symlink";
    return false;
  }
  ec.clear();
  if (fs::exists(safe, ec) && !ec) {
    if (!fs::is_directory(safe) || fs::is_symlink(safe)) {
      if (error)
        *error = "DENIED: package dest";
      return false;
    }
    fs::remove_all(safe, ec);
    if (ec) {
      if (error)
        *error = "DENIED: cannot replace package dir";
      return false;
    }
  }
  fs::create_directories(safe, ec);
  if (ec || fs::is_symlink(safe) || !fs::is_directory(safe) ||
      !PathUnder(store_c, safe, error, "package")) {
    if (error && error->empty())
      *error = "DENIED: package mkdir";
    return false;
  }
  return true;
}

bool PackageLayoutOk(const fs::path& dir, std::string* error) {
  std::error_code ec;
  if (fs::is_symlink(dir, ec) || !fs::is_directory(dir)) {
    if (error)
      *error = "DENIED: .plna must be a directory";
    return false;
  }
  static constexpr const char* kFiles[] = {
      "manifest.json", "manifest.json.sig", "content.sqfs", "content.sqfs.sig"};
  bool seen[4] = {};
  int n = 0;
  ec.clear();
  for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    const fs::path p = it->path();
    std::error_code sec;
    if (fs::is_symlink(p, sec)) {
      if (error)
        *error = "DENIED: symlink inside .plna";
      return false;
    }
    if (!fs::is_regular_file(p)) {
      if (error)
        *error = "DENIED: .plna layout";
      return false;
    }
    const auto fname = p.filename().string();
    bool known = false;
    for (int i = 0; i < 4; ++i) {
      if (fname == kFiles[i]) {
        seen[i] = true;
        known = true;
        break;
      }
    }
    if (!known) {
      if (error)
        *error = "DENIED: unexpected file in .plna";
      return false;
    }
    ++n;
  }
  if (ec || n != 4) {
    if (error)
      *error = "DENIED: .plna layout";
    return false;
  }
  for (bool s : seen) {
    if (!s) {
      if (error)
        *error = "DENIED: .plna layout";
      return false;
    }
  }
  return true;
}

bool VerifyPlnaSigs(const fs::path& dir, const std::vector<uint8_t>& pub, std::string* error) {
  try {
    if (!plna::crypto::VerifyFileDetached(
            (dir / "manifest.json").string(), (dir / "manifest.json.sig").string(), pub)) {
      if (error)
        *error = "DENIED: manifest signature";
      return false;
    }
    if (!plna::crypto::VerifyFileDetached(
            (dir / "content.sqfs").string(), (dir / "content.sqfs.sig").string(), pub)) {
      if (error)
        *error = "DENIED: content signature";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: package signature";
    return false;
  }
  return true;
}

bool LoadPublisherPub(const fs::path& pub_path, std::vector<uint8_t>* pub, std::string* error) {
  std::error_code ec;
  if (fs::is_symlink(pub_path, ec) || !fs::is_regular_file(pub_path)) {
    if (error)
      *error = "DENIED: publisher pubkey";
    return false;
  }
  try {
    if (!plna::crypto::LoadPublicKeyRaw(pub_path.string(), *pub) || pub->size() != 32) {
      if (error)
        *error = "DENIED: publisher pubkey";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: publisher pubkey";
    return false;
  }
  return true;
}

bool ReadManifest(const fs::path& dir, plna::manifest::Manifest* m, std::string* error) {
  try {
    std::ifstream in(dir / "manifest.json");
    if (!in) {
      if (error)
        *error = "DENIED: manifest parse";
      return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), {});
    *m = plna::manifest::Parse(text);
  } catch (...) {
    if (error)
      *error = "DENIED: manifest parse";
    return false;
  }
  if (!plna::manifest::Validate(*m).empty()) {
    if (error)
      *error = "DENIED: manifest invalid";
    return false;
  }
  if (!SafeToken(m->package) || !SafeToken(m->version) || !SafeToken(m->publisher)) {
    if (error)
      *error = "DENIED: manifest identity";
    return false;
  }
  return true;
}

bool ContentHashOk(const fs::path& dir, const plna::manifest::Manifest& m, std::string* error) {
  try {
    const auto actual = plna::crypto::Sha512HexFile((dir / "content.sqfs").string());
    if (!plna::crypto::SecureEqual(actual, plna::manifest::ContentHashHex(m))) {
      if (error)
        *error = "DENIED: content hash";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: content hash";
    return false;
  }
  return true;
}

bool CatalogEntryShapeOk(const json& e) {
  if (!e.is_object())
    return false;
  const auto id = e.value("id", "");
  const auto ver = e.value("version", "");
  const auto pub = e.value("publisher", "");
  const auto path = e.value("path", "");
  const auto sha = e.value("sha256_sqfs", "");
  if (!SafeToken(id) || !SafeToken(ver) || !SafeToken(pub))
    return false;
  if (path != std::string("pkgs/") + id + "-" + ver + ".plna")
    return false;
  if (sha.size() != 64)
    return false;
  for (char c : sha) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return false;
  }
  return true;
}

bool ResignCatalog(const fs::path& store,
                   const json& entries,
                   std::span<const uint8_t> hub_priv_seed32,
                   std::string* error) {
  fs::path idx, sig;
  if (!JoinUnderSysroot(store.string(), "index.json", &idx) ||
      !JoinUnderSysroot(store.string(), "index.json.sig", &sig)) {
    if (error)
      *error = "DENIED: hub-store index path";
    return false;
  }
  std::error_code ec;
  if (fs::is_symlink(idx, ec) || !fs::is_regular_file(idx)) {
    if (error)
      *error = "DENIED: hub-store index.json";
    return false;
  }
  if (fs::is_symlink(sig, ec) || !fs::is_regular_file(sig)) {
    if (error)
      *error = "DENIED: hub catalog signature missing";
    return false;
  }
  std::vector<uint8_t> pub;
  if (!plna::crypto::PublicKeyFromSeed(hub_priv_seed32, pub) || pub.size() != 32) {
    if (error)
      *error = "DENIED: hub catalog key";
    return false;
  }
  try {
    if (!plna::crypto::VerifyFileDetached(idx.string(), sig.string(), pub)) {
      if (error)
        *error = "DENIED: hub catalog signature invalid";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: hub catalog signature invalid";
    return false;
  }
  json index;
  try {
    std::ifstream in(idx);
    index = json::parse(in);
  } catch (...) {
    if (error)
      *error = "DENIED: hub catalog parse";
    return false;
  }
  if (!index.is_object() || index.value("plna_store_format", 0) != 1) {
    if (error)
      *error = "DENIED: hub catalog format";
    return false;
  }
  json kept = json::array();
  if (index.contains("packages") && index["packages"].is_array()) {
    for (const auto& e : index["packages"]) {
      if (!CatalogEntryShapeOk(e)) {
        if (error)
          *error = "DENIED: hub catalog entry invalid";
        return false;
      }
      bool drop = false;
      for (const auto& n : entries) {
        if (e.value("id", "") == n.value("id", "") &&
            e.value("version", "") == n.value("version", "")) {
          drop = true;
          break;
        }
      }
      if (!drop)
        kept.push_back(e);
    }
  } else if (index.contains("packages")) {
    if (error)
      *error = "DENIED: hub catalog packages";
    return false;
  }
  for (const auto& n : entries) {
    if (!CatalogEntryShapeOk(n)) {
      if (error)
        *error = "DENIED: hub catalog entry invalid";
      return false;
    }
    kept.push_back(n);
  }
  index["packages"] = std::move(kept);
  if (!WriteTextNoFollow(idx, store.string(), index.dump(2) + "\n", error))
    return false;
  fs::remove(sig, ec);
  if (ec) {
    if (error)
      *error = "DENIED: catalog sig replace";
    return false;
  }
  try {
    if (!plna::crypto::SignFileDetached(idx.string(), sig.string(), hub_priv_seed32)) {
      if (error)
        *error = "DENIED: cannot sign hub catalog";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: cannot sign hub catalog";
    return false;
  }
  if (fs::is_symlink(sig) || !fs::is_regular_file(sig)) {
    if (error)
      *error = "DENIED: catalog sig missing";
    return false;
  }
  try {
    if (!plna::crypto::VerifyFileDetached(idx.string(), sig.string(), pub)) {
      if (error)
        *error = "DENIED: hub catalog resign verify";
      return false;
    }
  } catch (...) {
    if (error)
      *error = "DENIED: hub catalog resign verify";
    return false;
  }
  return true;
}

void ScrubPackageIds(const std::string& root, const std::vector<std::string>& ids) {
  for (const auto& id : ids) {
    if (!SafeToken(id))
      continue;
    RemoveUnderSysroot(root, fs::path("data") / "app-images" / (id + ".sqfs"));
    RemoveUnderSysroot(root, fs::path("data") / "system" / "packages" / (id + ".json"));
    RemoveAllUnderSysroot(root, fs::path("apps") / id);
    RemoveAllUnderSysroot(root, fs::path("data") / "apps" / id);
  }
}

bool StageOnePlna(const std::string& root,
                  const fs::path& store,
                  const fs::path& src,
                  json* entry,
                  std::string* error) {
  const std::string dirname = src.filename().string();
  if (!PackageLayoutOk(src, error))
    return false;
  plna::manifest::Manifest m;
  if (!ReadManifest(src, &m, error))
    return false;
  if (dirname != m.package + "-" + m.version + ".plna") {
    if (error)
      *error = "DENIED: package directory name";
    return false;
  }
  const fs::path pub_path =
      fs::path(root) / "plna" / "keys" / "publishers" / (m.publisher + ".pub");
  std::vector<uint8_t> pub;
  if (!LoadPublisherPub(pub_path, &pub, error))
    return false;
  if (!VerifyPlnaSigs(src, pub, error))
    return false;
  if (!ContentHashOk(src, m, error))
    return false;

  static constexpr const char* kFiles[] = {
      "manifest.json", "manifest.json.sig", "content.sqfs", "content.sqfs.sig"};
  const fs::path dest_pkgs = store / "pkgs" / dirname;
  const fs::path dest_top = store / dirname;
  if (!PreparePkgDir(store, dest_pkgs, error))
    return false;
  if (!PreparePkgDir(store, dest_top, error))
    return false;
  for (const char* f : kFiles) {
    if (!CopyPackageFile(src / f, dest_pkgs / f, src.string(), store.string(), error))
      return false;
    if (!CopyPackageFile(src / f, dest_top / f, src.string(), store.string(), error))
      return false;
  }
  if (!VerifyPlnaSigs(dest_pkgs, pub, error))
    return false;
  if (!ContentHashOk(dest_pkgs, m, error))
    return false;
  if (!VerifyPlnaSigs(dest_top, pub, error))
    return false;
  if (!ContentHashOk(dest_top, m, error))
    return false;

  std::string sha256;
  try {
    sha256 = plna::crypto::Sha256HexFile((dest_pkgs / "content.sqfs").string());
  } catch (...) {
    if (error)
      *error = "DENIED: content sha256";
    return false;
  }
  if (sha256.size() != 64) {
    if (error)
      *error = "DENIED: content sha256";
    return false;
  }
  const fs::path mirror = store / "publishers" / (m.publisher + ".pub");
  if (!CopyNofollowRegular(pub_path, mirror, root, store.string(), error))
    return false;

  *entry = json{{"id", m.package},
                {"version", m.version},
                {"abi", m.abi ? *m.abi : std::string("any")},
                {"sha256_sqfs", sha256},
                {"publisher", m.publisher},
                {"path", std::string("pkgs/") + dirname}};
  return true;
}

bool IngestImpl(const std::string& root,
                const std::string& src_plna_dir,
                std::span<const uint8_t> hub_priv_seed32,
                std::string* error) {
  if (hub_priv_seed32.size() != 32) {
    if (error)
      *error = "DENIED: hub store needs 32-byte seed";
    return false;
  }
  if (src_plna_dir.empty()) {
    if (error)
      *error = "DENIED: seed packages dir";
    return false;
  }
  const fs::path src(src_plna_dir);
  std::error_code ec;
  if (fs::is_symlink(src, ec) || !fs::is_directory(src)) {
    if (error)
      *error = "DENIED: seed packages dir";
    return false;
  }
  const fs::path store = fs::path(root) / "data" / "hub-store";
  if (fs::is_symlink(store) || !fs::is_directory(store) || fs::is_symlink(store / "pkgs") ||
      !fs::is_directory(store / "pkgs") || fs::is_symlink(store / "publishers") ||
      !fs::is_directory(store / "publishers")) {
    if (error)
      *error = "DENIED: hub-store missing";
    return false;
  }

  std::vector<fs::path> pkgs;
  // Single .plna directory OR a seed folder of *.plna children.
  if (IsPlnaDirName(src.filename().string())) {
    pkgs.push_back(src);
  } else {
    ec.clear();
    for (fs::directory_iterator it(src, ec), end; !ec && it != end; it.increment(ec)) {
      const fs::path p = it->path();
      std::error_code sec;
      if (fs::is_symlink(p, sec)) {
        if (error)
          *error = "DENIED: symlink in seed packages";
        return false;
      }
      sec.clear();
      if (fs::is_directory(p, sec) && !sec) {
        if (!IsPlnaDirName(p.filename().string())) {
          if (error)
            *error = "DENIED: unexpected seed directory";
          return false;
        }
        pkgs.push_back(p);
        continue;
      }
      sec.clear();
      if (!fs::is_regular_file(p, sec) || sec) {
        if (error)
          *error = "DENIED: unexpected seed entry";
        return false;
      }
    }
    if (ec) {
      if (error)
        *error = "DENIED: cannot list seed packages";
      return false;
    }
  }
  std::sort(pkgs.begin(), pkgs.end());

  json entries = json::array();
  for (const auto& p : pkgs) {
    json entry;
    if (!StageOnePlna(root, store, p, &entry, error))
      return false;
    entries.push_back(std::move(entry));
  }
  return ResignCatalog(store, entries, hub_priv_seed32, error);
}

bool ResolveSeedDir(const std::string& root,
                    const std::string& seed_packages_dir,
                    fs::path* out,
                    bool* missing,
                    std::string* error) {
  *missing = false;
  if (seed_packages_dir.find('\n') != std::string::npos) {
    if (error)
      *error = "DENIED: seed packages path";
    return false;
  }
  fs::path candidate;
  const bool absolute = !seed_packages_dir.empty() && fs::path(seed_packages_dir).is_absolute();
  if (seed_packages_dir.empty()) {
    candidate = fs::path(root) / "plna" / "seed-packages";
  } else if (!absolute) {
    if (seed_packages_dir.find("..") != std::string::npos) {
      if (error)
        *error = "DENIED: seed packages path";
      return false;
    }
    candidate = fs::path(root) / seed_packages_dir;
  } else {
    candidate = fs::path(seed_packages_dir);
  }
  std::error_code ec;
  if (fs::is_symlink(candidate, ec)) {
    if (error)
      *error = "DENIED: seed packages dir is a symlink";
    return false;
  }
  ec.clear();
  if (!fs::exists(candidate, ec)) {
    *missing = true;
    return true;
  }
  ec.clear();
  if (!fs::is_directory(candidate, ec) || ec) {
    if (error)
      *error = "DENIED: seed packages path is not a directory";
    return false;
  }
  if (!absolute && !PathUnder(fs::path(root), candidate, error, "seed packages")) {
    return false;
  }
  *out = candidate;
  return true;
}

bool InstallRequiredHubPackages(const std::string& root,
                                const std::string& packaged_bin,
                                std::string* error) {
  const fs::path seed_path = fs::path(root) / "data" / "system" / "domain_seed.json";
  std::error_code ec;
  if (fs::is_symlink(seed_path, ec) || !fs::is_regular_file(seed_path)) {
    if (error)
      *error = "DENIED: domain_seed missing";
    return false;
  }
  json seed;
  try {
    std::ifstream in(seed_path);
    seed = json::parse(in);
  } catch (...) {
    if (error)
      *error = "DENIED: domain_seed parse";
    return false;
  }
  if (!seed.contains("hub_packages") || !seed["hub_packages"].is_array()) {
    if (error)
      *error = "DENIED: hub_packages missing";
    return false;
  }

  struct Req {
    std::string id;
    std::string version;
    bool store = false;
  };
  std::vector<Req> reqs;
  auto seen = [&](const std::string& id, const std::string& version) {
    for (const auto& r : reqs) {
      if (r.id == id && r.version == version)
        return true;
    }
    return false;
  };
  for (const auto& p : seed["hub_packages"]) {
    if (!p.is_object()) {
      if (error)
        *error = "DENIED: hub_packages entry";
      return false;
    }
    if (p.contains("required") && !p["required"].is_boolean()) {
      if (error)
        *error = "DENIED: hub_packages required flag";
      return false;
    }
    // Omit flag → required (match Rust seed_wishlist / domain seed contract).
    if (!p.value("required", true))
      continue;
    Req r;
    r.id = p.value("id", "");
    r.version = p.value("version", "");
    if (!SafeToken(r.id) || !SafeToken(r.version)) {
      if (error)
        *error = "DENIED: hub_packages id";
      return false;
    }
    if (!seen(r.id, r.version))
      reqs.push_back(std::move(r));
  }
  // store_packages are installed as well. required=false on hub_packages
  // still skips those hub entries. A bad or missing store blob fails closed.
  if (seed.contains("store_packages")) {
    if (!seed["store_packages"].is_array()) {
      if (error)
        *error = "DENIED: store_packages";
      return false;
    }
    for (const auto& p : seed["store_packages"]) {
      if (!p.is_object()) {
        if (error)
          *error = "DENIED: store_packages entry";
        return false;
      }
      Req r;
      r.store = true;
      r.id = p.value("id", "");
      r.version = p.value("version", "");
      if (!SafeToken(r.id) || !SafeToken(r.version)) {
        if (error)
          *error = "DENIED: store_packages id";
        return false;
      }
      if (!seen(r.id, r.version))
        reqs.push_back(std::move(r));
    }
  }
  if (reqs.empty())
    return true;

  if (packaged_bin.empty() || fs::is_symlink(fs::path(packaged_bin)) ||
      !fs::is_regular_file(packaged_bin)) {
    if (error)
      *error = "DENIED: packaged required for hub packages";
    return false;
  }

  const fs::path store = fs::path(root) / "data" / "hub-store";
  auto kind = [](const Req& r) -> const char* {
    return r.store ? "store package" : "required hub package";
  };
  for (const auto& r : reqs) {
    const std::string dirname = r.id + "-" + r.version + ".plna";
    if (!IsPlnaDirName(dirname)) {
      if (error)
        *error = std::string("DENIED: ") + kind(r) + " name";
      return false;
    }
    const fs::path dir = store / "pkgs" / dirname;
    if (fs::is_symlink(dir) || !fs::is_directory(dir)) {
      if (error)
        *error = std::string("DENIED: ") + kind(r) + " missing: " + r.id;
      return false;
    }
    plna::manifest::Manifest m;
    if (!ReadManifest(dir, &m, error))
      return false;
    if (m.package != r.id || m.version != r.version) {
      if (error)
        *error = std::string("DENIED: ") + kind(r) + " manifest";
      return false;
    }
    if (!plna::manifest::AbiAllowsInstall(m.abi, plna::manifest::HostAbi())) {
      if (error)
        *error = std::string("DENIED: ") + kind(r) + " ABI";
      return false;
    }
    const fs::path pub = fs::path(root) / "plna" / "keys" / "publishers" / (m.publisher + ".pub");
    std::vector<uint8_t> pub_bytes;
    if (!LoadPublisherPub(pub, &pub_bytes, error))
      return false;
  }

  std::vector<std::string> attempted;
  for (const auto& r : reqs) {
    const std::string dirname = r.id + "-" + r.version + ".plna";
    const fs::path dir = store / "pkgs" / dirname;
    plna::manifest::Manifest m;
    if (!ReadManifest(dir, &m, error)) {
      ScrubPackageIds(root, attempted);
      return false;
    }
    const fs::path pub = fs::path(root) / "plna" / "keys" / "publishers" / (m.publisher + ".pub");
    attempted.push_back(r.id);
    const int rc =
        RunCmd({packaged_bin, "install", dir.string(), "--pubkey", pub.string(), "--root", root});
    const fs::path reg = fs::path(root) / "data" / "system" / "packages" / (r.id + ".json");
    if (rc != 0 || fs::is_symlink(reg) || !fs::is_regular_file(reg)) {
      ScrubPackageIds(root, attempted);
      if (error)
        *error = "DENIED: packaged install failed: " + r.id;
      return false;
    }
  }
  return true;
}

}  // namespace

bool IngestLocalPlnaToHubStore(const std::string& root,
                               const std::string& src_plna_dir,
                               std::span<const uint8_t> hub_priv_seed32,
                               std::string* error) {
  try {
    return IngestImpl(root, src_plna_dir, hub_priv_seed32, error);
  } catch (...) {
    if (error)
      *error = "DENIED: hub package ingest failed";
    return false;
  }
}

bool AllowEmptyHubSeed() {
  // Test/dev escape only — never default-on on device images.
  const char* e = std::getenv("PLNA_ALLOW_EMPTY_HUB_SEED");
  return e && std::string_view(e) == "1";
}

bool RequireDomainSeedBlobs(const std::string& root, const fs::path& seed_dir, std::string* error) {
  const fs::path seed_path = fs::path(root) / "data" / "system" / "domain_seed.json";
  std::error_code ec;
  if (fs::is_symlink(seed_path, ec) || !fs::is_regular_file(seed_path)) {
    if (error)
      *error = "DENIED: domain_seed missing";
    return false;
  }
  json seed;
  try {
    std::ifstream in(seed_path);
    seed = json::parse(in);
  } catch (...) {
    if (error)
      *error = "DENIED: domain_seed parse";
    return false;
  }
  auto need = [&](const json& arr, const char* label) -> bool {
    if (!arr.is_array()) {
      if (error)
        *error = std::string("DENIED: ") + label;
      return false;
    }
    for (const auto& p : arr) {
      if (!p.is_object()) {
        if (error)
          *error = std::string("DENIED: ") + label + " entry";
        return false;
      }
      const auto id = p.value("id", "");
      const auto ver = p.value("version", "");
      if (!SafeToken(id) || !SafeToken(ver)) {
        if (error)
          *error = std::string("DENIED: ") + label + " id";
        return false;
      }
      const std::string dirname = id + "-" + ver + ".plna";
      if (!IsPlnaDirName(dirname)) {
        if (error)
          *error = "DENIED: seed package name";
        return false;
      }
      const fs::path dir = seed_dir / dirname;
      if (fs::is_symlink(dir, ec)) {
        if (error)
          *error = "DENIED: seed package is a symlink: " + id;
        return false;
      }
      if (!fs::is_directory(dir, ec) || ec) {
        if (error)
          *error = "DENIED: seed package missing: " + id;
        return false;
      }
    }
    return true;
  };
  if (seed.contains("hub_packages") && !need(seed["hub_packages"], "hub_packages")) {
    return false;
  }
  if (seed.contains("store_packages") && !need(seed["store_packages"], "store_packages")) {
    return false;
  }
  return true;
}

bool ApplyHubDomainPackages(const std::string& root,
                            const std::string& seed_packages_dir,
                            const std::string& packaged_bin,
                            std::span<const uint8_t> hub_priv_seed32,
                            std::string* error) {
  try {
    if (hub_priv_seed32.size() != 32) {
      if (error)
        *error = "DENIED: hub store needs 32-byte seed";
      return false;
    }
    fs::path seed;
    bool missing = false;
    if (!ResolveSeedDir(root, seed_packages_dir, &seed, &missing, error)) {
      return false;
    }
    if (missing) {
      if (AllowEmptyHubSeed())
        return true;
      if (error)
        *error = "DENIED: hub seed-packages required";
      return false;
    }
    if (!RequireDomainSeedBlobs(root, seed, error))
      return false;
    if (!IngestLocalPlnaToHubStore(root, seed.string(), hub_priv_seed32, error)) {
      return false;
    }
    if (!InstallRequiredHubPackages(root, packaged_bin, error))
      return false;
    return true;
  } catch (...) {
    if (error)
      *error = "DENIED: hub domain packages failed";
    return false;
  }
}

bool WriteKioskAfterEnroll(const std::string& root,
                           const std::string& device_role,
                           std::string* error,
                           std::string_view domain) {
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
  } else if (device_role == "retail.pos" || device_role == "retail.self_checkout" ||
             device_role == "home.zone" || device_role == "hospitality.room" ||
             device_role == "education.lab") {
    j["mode"] = "kiosk";
  }
  // Hub claim: desktop admin + vertical seed metadata (packages via store later).
  if (device_role == "site.hub" && !domain.empty()) {
    j["source"] = "hub_oobe";
    j["domain"] = std::string(domain);
    j["allow_install"] = true;  // Hub may ingest site .plna for terminals
    j["allow_settings"] = true;
    if (domain == "game_club") {
      j["seed_profile"] = "game_club.server";
    } else if (domain == "retail" || domain == "retail_sco") {
      j["seed_profile"] = "retail.server";
    } else if (domain == "smart_home") {
      j["seed_profile"] = "smart_home.server";
    }
  }
  std::ofstream o(cell / "kiosk.json");
  if (!o) {
    if (error)
      *error = "DENIED: cannot write kiosk.json";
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
  const fs::path enroll_path = fs::path(root) / "data" / "system" / "enroll.json";
  if (!fs::is_regular_file(enroll_path)) {
    if (error)
      *error = "DENIED: enroll.json missing for store config";
    return false;
  }
  json enroll;
  try {
    std::ifstream in(enroll_path);
    enroll = json::parse(in);
  } catch (...) {
    if (error)
      *error = "DENIED: enroll.json corrupt";
    return false;
  }
  if (!enroll.contains("hub") || !enroll["hub"].is_object()) {
    // Optional: enroll without hub is valid for offline apply-only sites.
    return true;
  }
  const auto& hub = enroll["hub"];
  json cfg{{"mode", "terminal"}, {"hub", hub}, {"source", "oobe"}};
  const fs::path out = fs::path(root) / "data" / "system" / "store_terminal.json";
  std::ofstream o(out);
  if (!o) {
    if (error)
      *error = "DENIED: cannot write store_terminal.json";
    return false;
  }
  o << cfg.dump(2) << "\n";
  return true;
}

bool ResolveLauncherBinary(const std::string& root,
                           const std::string& package_id,
                           std::string* out_bin,
                           std::string* error) {
  if (!out_bin) {
    if (error)
      *error = "DENIED: out required";
    return false;
  }
  if (package_id.empty() || package_id.find('/') != std::string::npos ||
      package_id.find("..") != std::string::npos) {
    if (error)
      *error = "DENIED: invalid launcher package id";
    return false;
  }
  const fs::path reg = fs::path(root) / "data" / "system" / "packages" / (package_id + ".json");
  if (!fs::is_regular_file(reg)) {
    if (error)
      *error = "DENIED: launcher package not installed";
    return false;
  }
  json m;
  try {
    std::ifstream in(reg);
    m = json::parse(in);
  } catch (...) {
    if (error)
      *error = "DENIED: package manifest corrupt";
    return false;
  }
  const std::string entry = m.value("entry", "");
  if (entry.empty() || entry.find("..") != std::string::npos || entry[0] == '/') {
    if (error)
      *error = "DENIED: bad package entry";
    return false;
  }
  const fs::path rootfs = fs::path(root) / "apps" / package_id / "rootfs";
  const fs::path bin = rootfs / entry;
  std::error_code ec;
  const auto canon_root = fs::weakly_canonical(rootfs, ec);
  if (ec) {
    if (error)
      *error = "DENIED: launcher rootfs";
    return false;
  }
  const auto canon_bin = fs::weakly_canonical(bin, ec);
  if (ec) {
    if (error)
      *error = "DENIED: launcher path";
    return false;
  }
  const auto& rs = canon_root.string();
  const auto& bs = canon_bin.string();
  if (bs != rs &&
      (bs.size() <= rs.size() || bs.compare(0, rs.size(), rs) != 0 || bs[rs.size()] != '/')) {
    if (error)
      *error = "DENIED: launcher path escape";
    return false;
  }
  if (!fs::is_regular_file(canon_bin)) {
    if (error)
      *error = "DENIED: launcher binary missing";
    return false;
  }
  *out_bin = canon_bin.string();
  return true;
}

bool ApplyEnrollFromFile(const std::string& root,
                         const std::string& enroll_bin,
                         const std::string& profile_path,
                         const std::string& hub_pub_path,
                         const std::string& hub_store,
                         const std::string& packaged_bin,
                         std::string* error) {
  if (!fs::exists(enroll_bin)) {
    if (error)
      *error = "DENIED: plna-enroll binary missing";
    return false;
  }
  if (!fs::exists(profile_path) || !fs::exists(hub_pub_path)) {
    if (error)
      *error = "DENIED: enroll profile or hub pub missing";
    return false;
  }

  {
    std::vector<std::string> verify = {
        enroll_bin, "verify", "--profile", profile_path, "--pub", hub_pub_path};
    const int vc = RunCmd(verify);
    if (vc != 0) {
      if (error)
        *error = "DENIED: enroll verify failed";
      return false;
    }
  }

  // Trust material before apply so a TLS denial cannot leave a half-enrolled
  // device that skips OOBE.
  if (!InstallHubTlsCert(root, hub_store, profile_path, error))
    return false;

  std::vector<std::string> apply = {
      enroll_bin, "apply", "--root", root, "--profile", profile_path, "--pub", hub_pub_path};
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
    if (error)
      *error = "DENIED: enroll apply failed";
    return false;
  }

  const auto role = ReadDeviceRole(root);
  if (role.empty()) {
    RollbackEnrollCell(root);
    if (error)
      *error = "DENIED: device_role missing after apply";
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

int RunOobeTty(const std::string& root,
               const std::string& enroll_bin,
               const std::string& hub_pub,
               const std::string& hub_store,
               const std::string& packaged_bin,
               const std::string& securityd_bin) {
  std::cout << "\n\033[1;38;2;57;255;20mPLNA OOBE\033[0m — blank device (ADR-011)\n"
            << "Security by devopstem. Fail closed.\n\n";

  // 1) Language
  std::cout << "[1/4] Language\n  1) English (en)\n  2) Русский (ru)\n> ";
  std::string line;
  if (!std::getline(std::cin, line))
    return 1;
  std::string lang = "en";
  if (line == "2" || line == "ru" || line == "RU")
    lang = "ru";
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
  if (!std::getline(std::cin, line))
    return 1;
  std::string ssid = ssids.empty() ? "PLNA-Store" : ssids[0];
  try {
    const size_t idx = static_cast<size_t>(std::stoul(line));
    if (idx >= 1 && idx <= ssids.size())
      ssid = ssids[idx - 1];
  } catch (...) {
    if (!line.empty())
      ssid = line;
  }
  if (!ConnectWifiViaNetd(root, ssid, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  std::cout << "  ok wifi=" << ssid << " (netd/trusted)\n\n";

  // 3) Enroll QR payload file (text from plna-enroll qr)
  std::cout << "[3/4] Enroll — path to signed profile JSON "
               "(from hub QR / plna-enroll qr)\n"
            << "  hub pub: " << (hub_pub.empty() ? "(required via --hub-pub)" : hub_pub) << "\n> ";
  if (!std::getline(std::cin, line))
    return 1;
  if (line.empty() || hub_pub.empty()) {
    std::cerr << "DENIED: profile path and --hub-pub required\n";
    return 1;
  }
  if (!ApplyEnrollFromFile(root, enroll_bin, line, hub_pub, hub_store, packaged_bin, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  if (!WriteTerminalStoreConfig(root, &err)) {
    std::cerr << err << "\n";
    return 1;
  }

  // 4) Owner PIN (required — fail closed)
  std::cout << "\n[4/4] Owner PIN (6..32 chars, not trivial)\n> ";
  if (!std::getline(std::cin, line))
    return 1;
  const std::string pin = line;
  std::cout << "  confirm PIN\n> ";
  if (!std::getline(std::cin, line))
    return 1;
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

}  // namespace plna::shell
