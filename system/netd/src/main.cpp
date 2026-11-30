#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "plna/crypto/base64.hpp"
#include "plna/hal/sysfs.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

// Trusted Wi-Fi profiles (stub): no wpa_supplicant yet. Failover flag only.
struct WifiState {
  std::mutex mu;
  std::string active_ssid;
  std::string link = "stub-disconnected";  // stub-wifi | stub-cellular | stub-disconnected
  std::vector<nlohmann::json> trusted;
};

WifiState g_wifi;

fs::path WifiProfilesPath(const fs::path& root) {
  return root / "data" / "system" / "wifi_profiles.json";
}

void LoadWifiProfiles(const fs::path& root) {
  std::lock_guard lock(g_wifi.mu);
  g_wifi.trusted.clear();
  const auto p = WifiProfilesPath(root);
  if (!fs::exists(p)) {
    g_wifi.trusted = {
        {{"ssid", "PLNA-Store"}, {"priority", 100}, {"failover_cellular", true}},
        {{"ssid", "PLNA-GameClub"}, {"priority", 90}, {"failover_cellular", true}},
    };
    return;
  }
  std::ifstream in(p);
  auto j = nlohmann::json::parse(in);
  if (j.contains("trusted") && j["trusted"].is_array()) {
    g_wifi.trusted = j["trusted"].get<std::vector<nlohmann::json>>();
  }
  g_wifi.active_ssid = j.value("active_ssid", "");
  g_wifi.link = j.value("link", "stub-disconnected");
}

void SaveWifiProfiles(const fs::path& root) {
  nlohmann::json j{
      {"trusted", g_wifi.trusted},
      {"active_ssid", g_wifi.active_ssid},
      {"link", g_wifi.link},
  };
  fs::create_directories(WifiProfilesPath(root).parent_path());
  std::ofstream out(WifiProfilesPath(root));
  out << j.dump(2) << "\n";
}

std::string LowerAscii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

bool HostNameBlocked(const std::string& host) {
  if (host.empty()) return true;
  const auto h = LowerAscii(host);
  if (h == "localhost" || h == "metadata" || h.rfind("metadata.", 0) == 0) {
    return true;
  }
  return false;
}

bool Ipv4Blocked(std::uint32_t be) {
  const std::uint32_t ip = ntohl(be);
  const std::uint8_t a = static_cast<std::uint8_t>((ip >> 24) & 0xff);
  const std::uint8_t b = static_cast<std::uint8_t>((ip >> 16) & 0xff);
  if (a == 0) return true;                 // 0.0.0.0/8
  if (a == 127) return true;               // loopback
  if (a == 10) return true;                // 10/8
  if (a == 169 && b == 254) return true;   // link-local / metadata
  if (a == 192 && b == 168) return true;   // 192.168/16
  if (a == 172 && b >= 16 && b <= 31) return true;
  return false;
}

bool IpLiteralBlocked(const std::string& ip_in) {
  if (ip_in.empty()) return true;
  const auto ip = LowerAscii(ip_in);
  in_addr a4{};
  if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
    return Ipv4Blocked(a4.s_addr);
  }
  in6_addr a6{};
  if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
    // ULA fc00::/7 — not always available as IN6_IS_ADDR_UNIQUELOCAL.
    if ((a6.s6_addr[0] & 0xfe) == 0xfc) return true;
    if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) ||
        IN6_IS_ADDR_LINKLOCAL(&a6) || IN6_IS_ADDR_SITELOCAL(&a6) ||
        IN6_IS_ADDR_MULTICAST(&a6)) {
      return true;
    }
    if (IN6_IS_ADDR_V4MAPPED(&a6)) {
      std::uint32_t v4 = 0;
      std::memcpy(&v4, &a6.s6_addr[12], 4);
      return Ipv4Blocked(v4);
    }
    return false;
  }
  // Not a parseable literal — leave hostname policy to HostNameBlocked.
  return false;
}

bool SockAddrBlocked(const sockaddr* sa) {
  if (sa->sa_family == AF_INET) {
    const auto* in = reinterpret_cast<const sockaddr_in*>(sa);
    return Ipv4Blocked(in->sin_addr.s_addr);
  }
  if (sa->sa_family == AF_INET6) {
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(sa);
    const auto& a6 = in6->sin6_addr;
    if ((a6.s6_addr[0] & 0xfe) == 0xfc) return true;
    if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) ||
        IN6_IS_ADDR_LINKLOCAL(&a6) || IN6_IS_ADDR_SITELOCAL(&a6) ||
        IN6_IS_ADDR_MULTICAST(&a6)) {
      return true;
    }
    if (IN6_IS_ADDR_V4MAPPED(&a6)) {
      std::uint32_t v4 = 0;
      std::memcpy(&v4, &a6.s6_addr[12], 4);
      return Ipv4Blocked(v4);
    }
    return false;
  }
  return true;
}

bool PathSafe(const std::string& path) {
  for (char c : path) {
    if (c == '\r' || c == '\n' || c == '\0') return false;
  }
  return true;
}

nlohmann::json ResolveHost(const std::string& host) {
  if (HostNameBlocked(host) || IpLiteralBlocked(host)) {
    throw std::runtime_error("host blocked by netd policy");
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const int rc = ::getaddrinfo(host.c_str(), nullptr, &hints, &res);
  if (rc != 0) {
    throw std::runtime_error(gai_strerror(rc));
  }
  nlohmann::json addrs = nlohmann::json::array();
  bool any_ok = false;
  for (auto* p = res; p; p = p->ai_next) {
    char buf[INET6_ADDRSTRLEN] = {};
    void* addr = nullptr;
    if (p->ai_family == AF_INET) {
      addr = &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr;
    } else if (p->ai_family == AF_INET6) {
      addr = &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr;
    }
    if (!addr) continue;
    if (!::inet_ntop(p->ai_family, addr, buf, sizeof(buf))) continue;
    if (IpLiteralBlocked(buf) || SockAddrBlocked(p->ai_addr)) {
      continue;  // skip blocked A/AAAA; do not return them to apps
    }
    any_ok = true;
    addrs.push_back(buf);
  }
  ::freeaddrinfo(res);
  if (!any_ok) {
    throw std::runtime_error("host resolves only to blocked addresses");
  }
  return nlohmann::json{{"host", host}, {"addrs", addrs}};
}

// Minimal HTTP/1.1 GET — apps never open sockets themselves.
nlohmann::json HttpGet(const std::string& host, const std::string& path,
                       int port, size_t max_bytes) {
  if (HostNameBlocked(host) || IpLiteralBlocked(host)) {
    throw std::runtime_error("host blocked by netd policy");
  }
  if (!PathSafe(path)) {
    throw std::runtime_error("path blocked by netd policy");
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string port_s = std::to_string(port);
  if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0) {
    throw std::runtime_error("DNS failed");
  }
  int fd = -1;
  for (auto* p = res; p; p = p->ai_next) {
    if (SockAddrBlocked(p->ai_addr)) continue;
    fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (fd < 0) continue;
    if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
    ::close(fd);
    fd = -1;
  }
  ::freeaddrinfo(res);
  if (fd < 0) throw std::runtime_error("connect failed (no allowed address)");

  std::ostringstream req;
  req << "GET " << (path.empty() ? "/" : path) << " HTTP/1.1\r\n"
      << "Host: " << host << "\r\n"
      << "User-Agent: plna-netd/0.6\r\n"
      << "Connection: close\r\n\r\n";
  const auto req_s = req.str();
  if (::send(fd, req_s.data(), req_s.size(), 0) < 0) {
    ::close(fd);
    throw std::runtime_error("send failed");
  }

  std::string raw;
  char buf[4096];
  while (raw.size() < max_bytes + 8192) {
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) break;
    raw.append(buf, static_cast<size_t>(n));
    if (raw.size() > max_bytes + 65536) break;
  }
  ::close(fd);

  const auto hdr_end = raw.find("\r\n\r\n");
  std::string headers = hdr_end == std::string::npos ? raw : raw.substr(0, hdr_end);
  std::string body =
      hdr_end == std::string::npos ? std::string() : raw.substr(hdr_end + 4);
  if (body.size() > max_bytes) body.resize(max_bytes);

  int status = 0;
  {
    std::istringstream hs(headers);
    std::string http;
    hs >> http >> status;
  }

  const auto* b =
      reinterpret_cast<const uint8_t*>(body.data());
  return nlohmann::json{
      {"host", host},
      {"path", path},
      {"status", status},
      {"bytes", body.size()},
      {"truncated", body.size() >= max_bytes},
      {"body_utf8_preview", body.size() > 512 ? body.substr(0, 512) : body},
      {"body_b64",
       plna::crypto::Base64Encode(std::span<const uint8_t>(b, body.size()))},
  };
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_wifi.mu);
      auto ifaces = plna::hal::ListNetworkInterfaces();
      resp.ok = true;
      resp.body = {
          {"service", "netd"},
          {"version", 3},
          {"policy", "block-local-and-rfc1918"},
          {"wifi_link", g_wifi.link},
          {"wifi_active_ssid", g_wifi.active_ssid},
          {"ifaces", ifaces},
          {"methods",
           {"status", "resolve", "http_get", "wifi_status", "ifaces",
            "wifi_list_trusted", "wifi_connect_trusted", "wifi_failover"}},
      };
    } else if (req.method == "ifaces") {
      resp.ok = true;
      resp.body = {{"ifaces", plna::hal::ListNetworkInterfaces()},
                   {"hal", "sysfs"}};
    } else if (req.method == "resolve") {
      resp.body = ResolveHost(req.body.at("host").get<std::string>());
      resp.ok = true;
    } else if (req.method == "http_get") {
      const std::string host = req.body.at("host").get<std::string>();
      const std::string path = req.body.value("path", "/");
      const int port = req.body.value("port", 80);
      const size_t max_bytes = req.body.value("max_bytes", 65536);
      resp.body = HttpGet(host, path, port, max_bytes);
      resp.ok = true;
    } else if (req.method == "wifi_status") {
      std::lock_guard lock(g_wifi.mu);
      auto ifaces = plna::hal::ListNetworkInterfaces();
      std::string wlan_state = "absent";
      for (const auto& i : ifaces) {
        if (i.value("type", "") == "wifi") {
          wlan_state = i.value("operstate", "unknown");
          break;
        }
      }
      resp.ok = true;
      resp.body = {
          {"mode", "hal+policy"},
          {"link", g_wifi.link},
          {"active_ssid", g_wifi.active_ssid},
          {"trusted_count", g_wifi.trusted.size()},
          {"wlan_operstate", wlan_state},
          {"ifaces", ifaces},
          {"note", "trusted SSID policy stub; wpa_supplicant not driven yet"},
      };
    } else if (req.method == "wifi_list_trusted") {
      std::lock_guard lock(g_wifi.mu);
      resp.ok = true;
      resp.body = {{"trusted", g_wifi.trusted}};
    } else if (req.method == "wifi_connect_trusted") {
      const std::string ssid = req.body.at("ssid").get<std::string>();
      std::lock_guard lock(g_wifi.mu);
      bool found = false;
      for (const auto& p : g_wifi.trusted) {
        if (p.value("ssid", "") == ssid) {
          found = true;
          break;
        }
      }
      if (!found) {
        resp.ok = false;
        resp.error = "ssid not in trusted profiles";
      } else {
        g_wifi.active_ssid = ssid;
        g_wifi.link = "stub-wifi";
        SaveWifiProfiles(root);
        resp.ok = true;
        resp.body = {{"connected", true},
                     {"ssid", ssid},
                     {"link", g_wifi.link}};
      }
    } else if (req.method == "wifi_failover") {
      // Simulate loss of Wi-Fi → cellular backup.
      std::lock_guard lock(g_wifi.mu);
      g_wifi.link = "stub-cellular";
      SaveWifiProfiles(root);
      resp.ok = true;
      resp.body = {{"link", g_wifi.link},
                   {"active_ssid", g_wifi.active_ssid},
                   {"failover", true}};
    } else {
      resp.ok = false;
      resp.error = "unknown method";
    }
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) root = args[++i];
  }
  fs::create_directories(root / "run" / "plna-ipc");
  fs::create_directories(root / "data" / "system");
  LoadWifiProfiles(root);
  const auto sock = (root / "run" / "plna-ipc" / "netd.sock").string();
  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "netd: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "netd: listening on " << sock << " (wifi profiles stub)"
            << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop) break;
      continue;
    }
    std::string raw;
    plna::ipc::Response resp;
    if (!plna::ipc::ReadFrame(cfd, raw)) {
      plna::ipc::CloseFd(cfd);
      continue;
    }
    try {
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                          req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
      } else {
        resp = Handle(req, root);
      }
    } catch (const std::exception& ex) {
      resp.ok = false;
      resp.error = ex.what();
    }
    plna::ipc::WriteFrame(cfd, plna::ipc::SerializeResponse(resp));
    plna::ipc::CloseFd(cfd);
  }
  plna::ipc::CloseFd(lfd);
  fs::remove(sock);
  return 0;
}

}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "netd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "netd serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "netd: " << ex.what() << "\n";
    return 1;
  }
}
