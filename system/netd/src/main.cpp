#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <ifaddrs.h>
#include <iostream>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <optional>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "plna/catalog/enroll_bind.hpp"
#include "plna/catalog/enroll_mint.hpp"
#include "plna/crypto/base64.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/hal/sysfs.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) {
  g_stop = 1;
}

// Trusted SSID allowlist + mediated nmcli associate (apps never own radio).
struct WifiState {
  std::mutex mu;
  std::string active_ssid;
  // wifi | offline | stub-wifi | stub-cellular | stub-disconnected | selected-pending
  std::string link = "offline";
  std::vector<nlohmann::json> trusted;
};

WifiState g_wifi;

fs::path WifiProfilesPath(const fs::path& root) {
  return root / "data" / "system" / "wifi_profiles.json";
}

bool DemoModeExact() {
  const char* demo = std::getenv("PLNA_DEMO");
  return demo && demo[0] == '1' && demo[1] == '\0';
}

bool SsidSafe(std::string_view ssid) {
  if (ssid.empty() || ssid.size() > 32)
    return false;
  for (unsigned char c : ssid) {
    if (c < 32 || c > 126)
      return false;
  }
  return true;
}

// fork/exec — never build an nmcli shell string (injection).
int RunArgv(const std::vector<std::string>& argv) {
  if (argv.empty())
    return 127;
  const pid_t pid = ::fork();
  if (pid < 0)
    return 127;
  if (pid == 0) {
    std::vector<char*> av;
    av.reserve(argv.size() + 1);
    for (const auto& a : argv)
      av.push_back(const_cast<char*>(a.c_str()));
    av.push_back(nullptr);
    ::execvp(av[0], av.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0)
    return 127;
  if (WIFEXITED(st))
    return WEXITSTATUS(st);
  return 127;
}

bool NmcliPresent() {
  return RunArgv({"nmcli", "-v"}) == 0;
}

// Associate via NetworkManager. Open nets: no password. Secured: psk required.
bool WifiAssociateNmcli(const std::string& ssid, const std::string& psk, std::string* detail) {
  std::vector<std::string> argv = {"nmcli", "device", "wifi", "connect", ssid};
  if (!psk.empty()) {
    argv.push_back("password");
    argv.push_back(psk);
  }
  const int rc = RunArgv(argv);
  if (rc == 0)
    return true;
  if (detail) {
    *detail = psk.empty() ? "nmcli connect failed (open or missing PSK)" : "nmcli connect failed";
  }
  return false;
}

void WifiDisconnectNmcliBestEffort() {
  // Best-effort radio leave; policy forget still clears profiles on failure.
  (void)RunArgv({"nmcli", "device", "disconnect", "wlan0"});
  (void)RunArgv({"nmcli", "device", "disconnect", "wlp1s0"});
}

void LoadWifiProfiles(const fs::path& root) {
  std::lock_guard lock(g_wifi.mu);
  g_wifi.trusted.clear();
  const auto p = WifiProfilesPath(root);
  if (!fs::exists(p)) {
    // Empty allowlist when no file — never invent SSIDs that forget/failover
    // would then persist to disk (fail closed).
    g_wifi.active_ssid.clear();
    g_wifi.link = "offline";
    return;
  }
  try {
    std::ifstream in(p);
    auto j = nlohmann::json::parse(in);
    if (j.contains("trusted") && j["trusted"].is_array()) {
      g_wifi.trusted = j["trusted"].get<std::vector<nlohmann::json>>();
    }
    g_wifi.active_ssid = j.value("active_ssid", "");
    g_wifi.link = j.value("link", "offline");
  } catch (...) {
    g_wifi.trusted.clear();
    g_wifi.active_ssid.clear();
    g_wifi.link = "offline";
  }
}

void SaveWifiProfiles(const fs::path& root) {
  nlohmann::json j{
      {"trusted", g_wifi.trusted},
      {"active_ssid", g_wifi.active_ssid},
      {"link", g_wifi.link},
  };
  const auto path = WifiProfilesPath(root);
  fs::create_directories(path.parent_path());
  // May contain optional psk — mode 0600, O_NOFOLLOW.
  std::error_code ec;
  if (fs::is_symlink(path, ec))
    fs::remove(path, ec);
  else if (fs::exists(path))
    fs::remove(path, ec);
  const std::string text = j.dump(2) + "\n";
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    return;
  const ssize_t n = ::write(fd, text.data(), text.size());
  ::close(fd);
  if (n != static_cast<ssize_t>(text.size()))
    fs::remove(path, ec);
}

// Reload disk under lock (shell may have appended trusted before connect).
void ReloadWifiProfilesLocked(const fs::path& root) {
  const auto p = WifiProfilesPath(root);
  if (!fs::exists(p))
    return;
  try {
    std::ifstream in(p);
    auto j = nlohmann::json::parse(in);
    if (j.contains("trusted") && j["trusted"].is_array()) {
      g_wifi.trusted = j["trusted"].get<std::vector<nlohmann::json>>();
    }
  } catch (...) {
  }
}

std::string LowerAscii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z')
      c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

bool HostNameBlocked(const std::string& host) {
  if (host.empty())
    return true;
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
  if (a == 0)
    return true;  // 0.0.0.0/8
  if (a == 127)
    return true;  // loopback
  if (a == 10)
    return true;  // 10/8
  if (a == 169 && b == 254)
    return true;  // link-local / metadata
  if (a == 192 && b == 168)
    return true;  // 192.168/16
  if (a == 172 && b >= 16 && b <= 31)
    return true;
  return false;
}

bool IpLiteralBlocked(const std::string& ip_in) {
  if (ip_in.empty())
    return true;
  const auto ip = LowerAscii(ip_in);
  in_addr a4{};
  if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
    return Ipv4Blocked(a4.s_addr);
  }
  in6_addr a6{};
  if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
    // ULA fc00::/7 — not always available as IN6_IS_ADDR_UNIQUELOCAL.
    if ((a6.s6_addr[0] & 0xfe) == 0xfc)
      return true;
    if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_LINKLOCAL(&a6) ||
        IN6_IS_ADDR_SITELOCAL(&a6) || IN6_IS_ADDR_MULTICAST(&a6)) {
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
    if ((a6.s6_addr[0] & 0xfe) == 0xfc)
      return true;
    if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_LINKLOCAL(&a6) ||
        IN6_IS_ADDR_SITELOCAL(&a6) || IN6_IS_ADDR_MULTICAST(&a6)) {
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
  if (path.empty() || path[0] != '/')
    return false;
  if (path.find("://") != std::string::npos)
    return false;
  for (char c : path) {
    if (c == '\r' || c == '\n' || c == '\0')
      return false;
  }
  return true;
}

// Hub store paths only (ADR-013). No arbitrary GET against the hub port.
bool HubStorePathSafe(const std::string& path) {
  if (!PathSafe(path))
    return false;
  if (path == "/v1/catalog" || path == "/v1/catalog.sig" || path == "/v1/site_epoch" ||
      path == "/v1/hub_rotate")
    return true;
  // /v1/pkgs/<id>/<version>/bundle
  constexpr const char* kPref = "/v1/pkgs/";
  if (path.rfind(kPref, 0) != 0)
    return false;
  if (path.size() < sizeof("/v1/pkgs/a/b/bundle"))
    return false;
  if (path.find("..") != std::string::npos)
    return false;
  const auto rest = path.substr(std::strlen(kPref));
  const auto slash1 = rest.find('/');
  if (slash1 == std::string::npos || slash1 == 0)
    return false;
  const auto rest2 = rest.substr(slash1 + 1);
  const auto slash2 = rest2.find('/');
  if (slash2 == std::string::npos || slash2 == 0)
    return false;
  if (rest2.substr(slash2) != "/bundle")
    return false;
  const auto id = rest.substr(0, slash1);
  const auto ver = rest2.substr(0, slash2);
  auto ok_seg = [](const std::string& s) {
    if (s.empty() || s.size() > 128)
      return false;
    for (unsigned char c : s) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '.' || c == '_' || c == '-';
      if (!ok)
        return false;
    }
    return true;
  };
  return ok_seg(id) && ok_seg(ver);
}

// Never allow as hub target even when signed into enroll (fail closed).
bool HubIpv4NeverAllowed(std::uint32_t be) {
  const std::uint32_t ip = ntohl(be);
  const std::uint8_t a = static_cast<std::uint8_t>((ip >> 24) & 0xff);
  if (a == 0)
    return true;  // 0.0.0.0/8
  if (a == 127)
    return true;  // loopback
  if (a == 169 && ((ip >> 16) & 0xff) == 254)
    return true;  // link-local
  if (a >= 224)
    return true;  // multicast / reserved
  return false;
}

bool HubHostNameSafe(const std::string& host) {
  if (host.empty() || HostNameBlocked(host))
    return false;
  for (unsigned char c : host) {
    if (c <= 32 || c == '/' || c == ':' || c == '\\' || c == '@')
      return false;
  }
  return true;
}

struct HubEndpoint {
  std::string host_header;
  std::string connect_host;
  bool connect_is_ipv4 = false;
  in_addr connect_ipv4{};
  int port = 0;
  // Signed enroll hub.tls. Absent → tls_known false (netd still uses TLS).
  bool tls_known = false;
  bool tls = false;
  // Lowercase hex SHA-256 of the hub certificate DER, or empty.
  std::string tls_pin_sha256;
};

bool HubPinHex(const std::string& pin) {
  if (pin.size() != 64)
    return false;
  for (unsigned char c : pin) {
    const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!hex)
      return false;
  }
  return true;
}

HubEndpoint LoadEnrolledHubEndpoint(const fs::path& root) {
  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
  plna::catalog::EnrollBind bind;
  const auto v = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!v.ok)
    throw std::runtime_error(v.error);
  if (!bind.present)
    throw std::runtime_error("DENIED: enroll missing");
  if (!bind.raw.contains("hub") || !bind.raw["hub"].is_object()) {
    throw std::runtime_error("DENIED: enroll hub missing");
  }
  const auto& hub = bind.raw["hub"];
  HubEndpoint ep;
  if (!hub.contains("port") || !hub["port"].is_number_integer()) {
    throw std::runtime_error("DENIED: enroll hub port missing");
  }
  ep.port = hub["port"].get<int>();
  if (ep.port < 1 || ep.port > 65535) {
    throw std::runtime_error("DENIED: enroll hub port missing");
  }
  const std::string host = hub.value("host", "");
  const std::string ipv4 = hub.value("ipv4", "");
  if (host.empty() && ipv4.empty()) {
    throw std::runtime_error("DENIED: enroll hub endpoint missing");
  }
  if (!host.empty() && !HubHostNameSafe(host)) {
    throw std::runtime_error("DENIED: enroll hub host blocked");
  }
  if (!ipv4.empty()) {
    if (::inet_pton(AF_INET, ipv4.c_str(), &ep.connect_ipv4) != 1) {
      throw std::runtime_error("DENIED: enroll hub ipv4 invalid");
    }
    if (HubIpv4NeverAllowed(ep.connect_ipv4.s_addr)) {
      throw std::runtime_error("DENIED: enroll hub address blocked");
    }
    ep.connect_is_ipv4 = true;
    ep.connect_host = ipv4;
  } else {
    ep.connect_host = host;
  }
  ep.host_header = !host.empty() ? host : ipv4;
  if (hub.contains("tls")) {
    if (!hub["tls"].is_boolean()) {
      throw std::runtime_error("DENIED: hub tls flag invalid");
    }
    ep.tls_known = true;
    ep.tls = hub["tls"].get<bool>();
  }
  if (hub.contains("tls_pin_sha256") && !hub["tls_pin_sha256"].is_null()) {
    if (!hub["tls_pin_sha256"].is_string()) {
      throw std::runtime_error("DENIED: hub tls pin invalid");
    }
    const auto pin = hub["tls_pin_sha256"].get<std::string>();
    if (!pin.empty()) {
      if (!HubPinHex(pin)) {
        throw std::runtime_error("DENIED: hub tls pin invalid");
      }
      ep.tls_pin_sha256 = LowerAscii(pin);
    }
  }
  return ep;
}

// Hub fetch is always TLS. Body may only force TLS on; signed hub.tls=false
// is rejected (plaintext hub LAN is fail-closed).
bool WantHubTls(const nlohmann::json& body, const HubEndpoint& ep) {
  if (ep.tls_known && !ep.tls) {
    throw std::runtime_error("DENIED: hub plaintext forbidden");
  }
  if (body.contains("tls")) {
    if (!body["tls"].is_boolean()) {
      throw std::runtime_error("DENIED: hub tls flag invalid");
    }
    if (!body["tls"].get<bool>()) {
      throw std::runtime_error("DENIED: hub plaintext forbidden");
    }
  }
  return true;
}

// Preview is a JSON string. Binary hub bundles (PLNA1) are not UTF-8;
// putting them in body_utf8_preview makes nlohmann::dump throw and kills netd.
// Bytes always travel in body_b64.
std::string Utf8Preview(const std::string& body) {
  const size_t n = body.size() > 512 ? 512 : body.size();
  for (size_t i = 0; i < n; ++i) {
    if (static_cast<unsigned char>(body[i]) >= 0x80)
      return {};
  }
  return body.substr(0, n);
}

struct Socket {
  int fd = -1;
  ~Socket() {
    if (fd >= 0)
      ::close(fd);
  }
  Socket() = default;
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
};

// Peer identity for hub TLS. Pin (signed enroll) wins over the trust file.
struct HubTlsTrust {
  bool use_pin = false;
  std::string pin_hex;
  std::vector<uint8_t> der;
};

struct HubTlsSession {
  SSL_CTX* ctx = nullptr;
  SSL* ssl = nullptr;
  ~HubTlsSession() {
    if (ssl)
      SSL_free(ssl);
    if (ctx)
      SSL_CTX_free(ctx);
  }
  HubTlsSession() = default;
  HubTlsSession(const HubTlsSession&) = delete;
  HubTlsSession& operator=(const HubTlsSession&) = delete;
};

std::vector<uint8_t> X509Der(X509* cert) {
  const int len = i2d_X509(cert, nullptr);
  if (len <= 0)
    throw std::runtime_error("DENIED: hub tls verify failed");
  std::vector<uint8_t> der(static_cast<size_t>(len));
  unsigned char* p = der.data();
  if (i2d_X509(cert, &p) != len) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  return der;
}

bool CertMatches(X509* cert, const HubTlsTrust& trust) {
  const auto der = X509Der(cert);
  if (trust.use_pin) {
    const auto hex = plna::crypto::Sha256Hex(der);
    return plna::crypto::SecureEqual(hex, trust.pin_hex);
  }
  if (der.size() != trust.der.size())
    return false;
  const std::string_view got(reinterpret_cast<const char*>(der.data()), der.size());
  const std::string_view expect(reinterpret_cast<const char*>(trust.der.data()), trust.der.size());
  return plna::crypto::SecureEqual(got, expect);
}

int HubTlsTrustIdx() {
  static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return idx;
}

int HubTlsVerify(int, X509_STORE_CTX* store) {
  if (!store || X509_STORE_CTX_get_error_depth(store) != 0)
    return 0;
  X509* cert = X509_STORE_CTX_get_current_cert(store);
  if (!cert)
    return 0;
  auto* ssl =
      static_cast<SSL*>(X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx()));
  if (!ssl)
    return 0;
  auto* trust = static_cast<HubTlsTrust*>(SSL_get_ex_data(ssl, HubTlsTrustIdx()));
  if (!trust)
    return 0;
  try {
    return CertMatches(cert, *trust) ? 1 : 0;
  } catch (...) {
    return 0;
  }
}

// PEM leaf at {sysroot}/data/system/hub.tls.crt. No symlink follow.
std::vector<uint8_t> LoadHubTrustDer(const fs::path& path) {
  std::error_code ec;
  const auto lst = fs::symlink_status(path, ec);
  if (ec || lst.type() != fs::file_type::regular) {
    throw std::runtime_error("DENIED: hub tls trust missing");
  }
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    throw std::runtime_error("DENIED: hub tls trust missing");
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 65536) {
    ::close(fd);
    throw std::runtime_error("DENIED: hub tls trust missing");
  }
  std::vector<char> buf(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < buf.size()) {
    const ssize_t n = ::read(fd, buf.data() + off, buf.size() - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      ::close(fd);
      throw std::runtime_error("DENIED: hub tls trust missing");
    }
    if (n == 0)
      break;
    off += static_cast<size_t>(n);
  }
  ::close(fd);
  buf.resize(off);
  BIO* bio = BIO_new_mem_buf(buf.data(), static_cast<int>(buf.size()));
  if (!bio)
    throw std::runtime_error("DENIED: hub tls trust missing");
  X509* x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!x)
    throw std::runtime_error("DENIED: hub tls trust missing");
  struct FreeX {
    void operator()(X509* p) const { X509_free(p); }
  };
  std::unique_ptr<X509, FreeX> hold(x);
  return X509Der(hold.get());
}

HubTlsTrust LoadHubTlsTrust(const HubEndpoint& ep, const fs::path& root) {
  HubTlsTrust trust;
  if (!ep.tls_pin_sha256.empty()) {
    trust.use_pin = true;
    trust.pin_hex = ep.tls_pin_sha256;
    return trust;
  }
  // No pin: exact peer cert must match the file. No anonymous TLS.
  trust.der = LoadHubTrustDer(root / "data" / "system" / "hub.tls.crt");
  if (trust.der.empty()) {
    throw std::runtime_error("DENIED: hub tls trust missing");
  }
  return trust;
}

void HandshakeHubTls(int fd, const HubEndpoint& ep, HubTlsTrust* trust, HubTlsSession* session) {
  if (HubTlsTrustIdx() < 0) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  session->ctx = SSL_CTX_new(TLS_client_method());
  if (!session->ctx)
    throw std::runtime_error("DENIED: hub tls verify failed");
  SSL_CTX_set_min_proto_version(session->ctx, TLS1_2_VERSION);
  SSL_CTX_set_options(session->ctx,
                      SSL_OP_NO_COMPRESSION | SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 |
                          SSL_OP_NO_TLSv1_1 | SSL_OP_IGNORE_UNEXPECTED_EOF);
  SSL_CTX_set_verify(session->ctx, SSL_VERIFY_PEER, HubTlsVerify);
  session->ssl = SSL_new(session->ctx);
  if (!session->ssl)
    throw std::runtime_error("DENIED: hub tls verify failed");
  if (SSL_set_fd(session->ssl, fd) != 1) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  if (SSL_set_ex_data(session->ssl, HubTlsTrustIdx(), trust) != 1) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  // Hostname/IP verification is mandatory on every path to SSL_connect
  // (Zero Trust + Sonar cpp:S5527). Empty host must not reach handshake.
  const std::string& expect_host = ep.host_header;
  if (expect_host.empty()) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  const char* host = expect_host.c_str();
  if (!ep.connect_is_ipv4) {
    SSL_set_tlsext_host_name(session->ssl, host);
  }
  // Unconditional — no branch between set1_host and SSL_connect can skip this.
  if (SSL_set1_host(session->ssl, host) != 1) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  X509_VERIFY_PARAM* vpm = SSL_get0_param(session->ssl);
  if (!vpm) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  // Prefer DNS hostname; fall back to IP literal (hub pin / connect-by-IP).
  if (X509_VERIFY_PARAM_set1_host(vpm, host, expect_host.size()) != 1 &&
      X509_VERIFY_PARAM_set1_ip_asc(vpm, host) != 1) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  if (SSL_connect(session->ssl) != 1) {
    throw std::runtime_error("DENIED: hub tls verify failed");
  }
  X509* peer = SSL_get1_peer_certificate(session->ssl);
  if (!peer)
    throw std::runtime_error("DENIED: hub tls verify failed");
  bool ok = false;
  try {
    ok = CertMatches(peer, *trust);
  } catch (...) {
    X509_free(peer);
    throw;
  }
  X509_free(peer);
  if (!ok)
    throw std::runtime_error("DENIED: hub tls verify failed");
}

bool IoWrite(SSL* ssl, int fd, const char* data, size_t n) {
  size_t off = 0;
  while (off < n) {
    if (ssl) {
      const int chunk = static_cast<int>(std::min<size_t>(n - off, 1 << 20));
      const int w = SSL_write(ssl, data + off, chunk);
      if (w <= 0)
        return false;
      off += static_cast<size_t>(w);
    } else {
      const ssize_t w = ::send(fd, data + off, n - off, MSG_NOSIGNAL);
      if (w < 0) {
        if (errno == EINTR)
          continue;
        return false;
      }
      if (w == 0)
        return false;
      off += static_cast<size_t>(w);
    }
  }
  return true;
}

ssize_t IoRead(SSL* ssl, int fd, char* buf, size_t cap) {
  if (ssl) {
    const int chunk = static_cast<int>(std::min<size_t>(cap, 1 << 20));
    return SSL_read(ssl, buf, chunk);
  }
  for (;;) {
    const ssize_t n = ::recv(fd, buf, cap, 0);
    if (n < 0 && errno == EINTR)
      continue;
    return n;
  }
}

// Does not close fd. Caller owns the socket (and optional SSL session).
nlohmann::json HttpExchange(int fd,
                            SSL* ssl,
                            const std::string& host_header,
                            const std::string& path,
                            size_t max_bytes,
                            const fs::path& root) {
  std::string hub_tok;
  {
    const fs::path tok_path = root / "data" / "system" / "hub.site.token";
    const int tfd = ::open(tok_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (tfd >= 0) {
      char tbuf[512];
      const ssize_t tn = ::read(tfd, tbuf, sizeof(tbuf) - 1);
      ::close(tfd);
      if (tn > 0) {
        hub_tok.assign(tbuf, static_cast<size_t>(tn));
        while (!hub_tok.empty() &&
               (hub_tok.back() == '\n' || hub_tok.back() == '\r' || hub_tok.back() == ' ')) {
          hub_tok.pop_back();
        }
      }
    }
  }
  if (hub_tok.size() < 16) {
    throw std::runtime_error("hub site token missing");
  }
  std::ostringstream req;
  req << "GET " << (path.empty() ? "/" : path) << " HTTP/1.1\r\n"
      << "Host: " << host_header << "\r\n"
      << "User-Agent: plna-netd/0.18\r\n"
      << "X-Plna-Hub-Token: " << hub_tok << "\r\n"
      << "Connection: close\r\n\r\n";
  const auto req_s = req.str();
  if (!IoWrite(ssl, fd, req_s.data(), req_s.size())) {
    throw std::runtime_error("send failed");
  }
  std::string raw;
  char buf[4096];
  while (raw.size() < max_bytes + 8192) {
    const ssize_t n = IoRead(ssl, fd, buf, sizeof(buf));
    if (n <= 0)
      break;
    raw.append(buf, static_cast<size_t>(n));
    if (raw.size() > max_bytes + 65536)
      break;
  }
  const auto hdr_end = raw.find("\r\n\r\n");
  std::string headers = hdr_end == std::string::npos ? raw : raw.substr(0, hdr_end);
  std::string body = hdr_end == std::string::npos ? std::string() : raw.substr(hdr_end + 4);
  if (body.size() > max_bytes)
    body.resize(max_bytes);
  int status = 0;
  {
    std::istringstream hs(headers);
    std::string http;
    hs >> http >> status;
  }
  const auto* b = reinterpret_cast<const uint8_t*>(body.data());
  return nlohmann::json{
      {"host", host_header},
      {"path", path},
      {"status", status},
      {"bytes", body.size()},
      {"truncated", body.size() >= max_bytes},
      {"body_utf8_preview", Utf8Preview(body)},
      {"body_b64", plna::crypto::Base64Encode(std::span<const uint8_t>(b, body.size()))},
      {"via", "http_get_hub"},
  };
}

void SetSocketTimeouts(int fd) {
  timeval tv{};
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool ConnectWithTimeout(int fd, const sockaddr* addr, socklen_t len, int timeout_ms) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0)
    return false;
  if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
    return false;
  const int rc = ::connect(fd, addr, len);
  if (rc == 0) {
    ::fcntl(fd, F_SETFL, flags);
    return true;
  }
  if (errno != EINPROGRESS) {
    ::fcntl(fd, F_SETFL, flags);
    return false;
  }
  pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLOUT;
  const int pr = ::poll(&pfd, 1, timeout_ms);
  if (pr <= 0) {
    ::fcntl(fd, F_SETFL, flags);
    return false;
  }
  int soerr = 0;
  socklen_t sl = sizeof(soerr);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
    ::fcntl(fd, F_SETFL, flags);
    return false;
  }
  ::fcntl(fd, F_SETFL, flags);
  return true;
}

// Hub-only GET: RFC1918 allowed solely for enrolled endpoint.
// TLS after connect when use_tls (default). Pin or hub.tls.crt required;
// checked before connect so a missing anchor does not open a socket.
nlohmann::json HttpGetHub(const HubEndpoint& ep,
                          const std::string& path,
                          size_t max_bytes,
                          bool use_tls,
                          const fs::path& root) {
  if (!HubStorePathSafe(path)) {
    throw std::runtime_error("path blocked by netd policy");
  }
  if (!ep.connect_is_ipv4) {
    // No DNS for hub fetch — enroll must carry authoritative ipv4 (anti-rebind).
    throw std::runtime_error("DENIED: enroll hub ipv4 required");
  }
  std::optional<HubTlsTrust> trust;
  if (use_tls) {
    trust = LoadHubTlsTrust(ep, root);
  }
  constexpr int kConnectTimeoutMs = 1500;
  Socket sock;
  sock.fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (sock.fd < 0)
    throw std::runtime_error("socket failed");
  SetSocketTimeouts(sock.fd);
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(ep.port));
  sa.sin_addr = ep.connect_ipv4;
  if (!ConnectWithTimeout(
          sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa), kConnectTimeoutMs)) {
    throw std::runtime_error("connect failed");
  }
  if (use_tls) {
    HubTlsSession tls;
    HandshakeHubTls(sock.fd, ep, &*trust, &tls);
    return HttpExchange(sock.fd, tls.ssl, ep.host_header, path, max_bytes, root);
  }
  return HttpExchange(sock.fd, nullptr, ep.host_header, path, max_bytes, root);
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
    if (!addr)
      continue;
    if (!::inet_ntop(p->ai_family, addr, buf, sizeof(buf)))
      continue;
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
nlohmann::json HttpGet(const std::string& host,
                       const std::string& path,
                       int port,
                       size_t max_bytes) {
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
    if (SockAddrBlocked(p->ai_addr))
      continue;
    fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (fd < 0)
      continue;
    if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0)
      break;
    ::close(fd);
    fd = -1;
  }
  ::freeaddrinfo(res);
  if (fd < 0)
    throw std::runtime_error("connect failed (no allowed address)");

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
    if (n <= 0)
      break;
    raw.append(buf, static_cast<size_t>(n));
    if (raw.size() > max_bytes + 65536)
      break;
  }
  ::close(fd);

  const auto hdr_end = raw.find("\r\n\r\n");
  std::string headers = hdr_end == std::string::npos ? raw : raw.substr(0, hdr_end);
  std::string body = hdr_end == std::string::npos ? std::string() : raw.substr(hdr_end + 4);
  if (body.size() > max_bytes)
    body.resize(max_bytes);

  int status = 0;
  {
    std::istringstream hs(headers);
    std::string http;
    hs >> http >> status;
  }

  const auto* b = reinterpret_cast<const uint8_t*>(body.data());
  return nlohmann::json{
      {"host", host},
      {"path", path},
      {"status", status},
      {"bytes", body.size()},
      {"truncated", body.size() >= max_bytes},
      {"body_utf8_preview", body.size() > 512 ? body.substr(0, 512) : body},
      {"body_b64", plna::crypto::Base64Encode(std::span<const uint8_t>(b, body.size()))},
  };
}

using NetdMethodFn = void (*)(const plna::ipc::BackendRequest&,
                              const fs::path&,
                              plna::ipc::Response&);

std::vector<std::string> SplitNmcliTerseFields(const std::string& row) {
  std::vector<std::string> parts;
  std::string cur;
  for (size_t i = 0; i < row.size(); ++i) {
    if (row[i] == '\\' && i + 1 < row.size()) {
      cur.push_back(row[++i]);
      continue;
    }
    if (row[i] == ':') {
      parts.push_back(cur);
      cur.clear();
      continue;
    }
    cur.push_back(row[i]);
  }
  parts.push_back(cur);
  return parts;
}

nlohmann::json WifiScanBody() {
  nlohmann::json networks = nlohmann::json::array();
  if (!NmcliPresent())
    return {{"networks", networks}, {"source", "no-nmcli"}};
  FILE* pipe = ::popen("nmcli -t -f SSID,SIGNAL,SECURITY device wifi list 2>/dev/null", "r");
  if (!pipe)
    return {{"networks", networks}, {"source", "empty"}};
  char line[512];
  while (std::fgets(line, sizeof(line), pipe) && networks.size() < 24) {
    std::string row(line);
    while (!row.empty() && (row.back() == '\n' || row.back() == '\r')) {
      row.pop_back();
    }
    if (row.empty())
      continue;
    const auto parts = SplitNmcliTerseFields(row);
    if (parts.empty())
      continue;
    std::string ssid = parts[0];
    if (ssid.empty() || ssid == "--")
      continue;
    bool bad = false;
    for (unsigned char ch : ssid) {
      if (ch < 32 || ch > 126) {
        bad = true;
        break;
      }
    }
    if (bad || ssid.size() > 32)
      continue;
    int signal = 0;
    std::string security;
    if (parts.size() >= 2) {
      try {
        signal = std::stoi(parts[1]);
      } catch (...) {
        signal = 0;
      }
    }
    if (parts.size() >= 3) {
      security = parts[2];
      for (size_t i = 3; i < parts.size(); ++i) {
        security.push_back(':');
        security += parts[i];
      }
    }
    networks.push_back({{"ssid", ssid}, {"signal", signal}, {"security", security}});
  }
  ::pclose(pipe);
  return {{"networks", networks}, {"source", networks.empty() ? "empty" : "nmcli"}};
}

void HandleStatus(const plna::ipc::BackendRequest&, const fs::path&, plna::ipc::Response& resp) {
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
       {"status",
        "resolve",
        "http_get",
        "http_get_hub",
        "wifi_status",
        "ifaces",
        "wifi_list_trusted",
        "wifi_scan",
        "wifi_connect_trusted",
        "wifi_forget",
        "wifi_failover"}},
      {"hub_fetch", "enroll-bound only (ADR-013)"},
  };
}

// Enrich sysfs iface list with IPv4 from getifaddrs (broker-owned; apps never call this).
nlohmann::json IfacesWithIpv4() {
  auto ifaces = plna::hal::ListNetworkInterfaces();
  std::unordered_map<std::string, nlohmann::json> ipv4_by_name;
  ifaddrs* head = nullptr;
  if (::getifaddrs(&head) == 0) {
    for (ifaddrs* p = head; p; p = p->ifa_next) {
      if (!p->ifa_name || !p->ifa_addr || p->ifa_addr->sa_family != AF_INET)
        continue;
      char buf[INET_ADDRSTRLEN] = {};
      const auto* sin = reinterpret_cast<sockaddr_in*>(p->ifa_addr);
      if (!::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)))
        continue;
      const std::string name(p->ifa_name);
      auto& arr = ipv4_by_name[name];
      if (!arr.is_array())
        arr = nlohmann::json::array();
      bool dup = false;
      for (const auto& x : arr) {
        if (x.is_string() && x.get<std::string>() == buf) {
          dup = true;
          break;
        }
      }
      if (!dup)
        arr.push_back(buf);
    }
    ::freeifaddrs(head);
  }
  for (auto& iface : ifaces) {
    if (!iface.is_object())
      continue;
    const auto name = iface.value("name", "");
    const auto it = ipv4_by_name.find(name);
    if (it != ipv4_by_name.end())
      iface["ipv4"] = it->second;
    else
      iface["ipv4"] = nlohmann::json::array();
  }
  return ifaces;
}

void HandleIfaces(const plna::ipc::BackendRequest&, const fs::path&, plna::ipc::Response& resp) {
  resp.ok = true;
  resp.body = {{"ifaces", IfacesWithIpv4()}, {"hal", "sysfs+getifaddrs"}};
}

void HandleResolve(const plna::ipc::BackendRequest& req,
                   const fs::path&,
                   plna::ipc::Response& resp) {
  resp.body = ResolveHost(req.body.at("host").get<std::string>());
  resp.ok = true;
}

void HandleHttpGet(const plna::ipc::BackendRequest& req,
                   const fs::path&,
                   plna::ipc::Response& resp) {
  const std::string host = req.body.at("host").get<std::string>();
  const std::string path = req.body.value("path", "/");
  const int port = req.body.value("port", 80);
  const size_t max_bytes = req.body.value("max_bytes", 65536);
  resp.body = HttpGet(host, path, port, max_bytes);
  resp.ok = true;
}

// Decode Hub HTTP JSON body (body_b64). status 404 → empty optional (miss).
std::optional<nlohmann::json> DecodeHubHttpJsonBody(const nlohmann::json& http_json,
                                                    const char* tag) {
  int status = 0;
  try {
    status = http_json.value("status", 0);
  } catch (...) {
    throw std::runtime_error(std::string("DENIED: ") + tag + " http");
  }
  if (status == 404)
    return std::nullopt;
  if (status != 200)
    throw std::runtime_error(std::string("DENIED: ") + tag + " http");
  std::string b64;
  try {
    b64 = http_json.value("body_b64", "");
  } catch (...) {
    throw std::runtime_error(std::string("DENIED: ") + tag + " body");
  }
  if (b64.empty())
    throw std::runtime_error(std::string("DENIED: ") + tag + " empty");
  std::vector<uint8_t> raw;
  try {
    raw = plna::crypto::Base64Decode(b64);
  } catch (...) {
    throw std::runtime_error(std::string("DENIED: ") + tag + " b64");
  }
  try {
    return nlohmann::json::parse(raw.begin(), raw.end());
  } catch (...) {
    throw std::runtime_error(std::string("DENIED: ") + tag + " json");
  }
}

void ApplySiteEpochHttpBody(const nlohmann::json& http_json, const fs::path& root) {
  auto doc = DecodeHubHttpJsonBody(http_json, "site_epoch");
  if (!doc)
    return;
  const auto applied = plna::catalog::ApplyLanSiteEnrollEpoch(root, *doc);
  if (!applied.ok)
    throw std::runtime_error(applied.error.empty() ? "DENIED: site_epoch" : applied.error);
}

void ApplyHubRotateHttpBody(const nlohmann::json& http_json, const fs::path& root) {
  auto doc = DecodeHubHttpJsonBody(http_json, "hub_rotate");
  if (!doc)
    return;
  const auto applied = plna::catalog::ApplyLanHubKeyRotate(root, *doc);
  if (!applied.ok)
    throw std::runtime_error(applied.error.empty() ? "DENIED: hub_rotate" : applied.error);
}

// Lost-Hub Step 1b/2 preflight: network miss → ignore; poisoned body → DENIED.
void SyncHubTrustFromHub(const HubEndpoint& ep, bool use_tls, const fs::path& root) {
  auto preflight = [&](const char* path, auto&& apply) {
    nlohmann::json got;
    try {
      got = HttpGetHub(ep, path, 65536, use_tls, root);
    } catch (...) {
      return;  // offline / transport residual — do not block catalog fetch
    }
    apply(got, root);  // 404 no-op inside apply; bad sig / non-200 → throw
  };
  // Key rotation first (old-key announce), then site epoch under current/new pub.
  preflight("/v1/hub_rotate", ApplyHubRotateHttpBody);
  preflight("/v1/site_epoch", ApplySiteEpochHttpBody);
}

void HandleHttpGetHub(const plna::ipc::BackendRequest& req,
                      const fs::path& root,
                      plna::ipc::Response& resp) {
  const auto ep = LoadEnrolledHubEndpoint(root);
  if (req.body.contains("host")) {
    const auto h = req.body.at("host").get<std::string>();
    if (h != ep.host_header && h != ep.connect_host) {
      throw std::runtime_error("DENIED: hub destination mismatch");
    }
  }
  if (req.body.contains("port")) {
    const int p = req.body.at("port").get<int>();
    if (p != ep.port) {
      throw std::runtime_error("DENIED: hub destination mismatch");
    }
  }
  const std::string path = req.body.value("path", "/");
  size_t max_bytes = req.body.value("max_bytes", 65536);
  constexpr size_t kMax = 4u * 1024u * 1024u;
  if (max_bytes > kMax)
    max_bytes = kMax;
  const bool use_tls = WantHubTls(req.body, ep);
  if (path == "/v1/hub_rotate") {
    resp.body = HttpGetHub(ep, path, max_bytes, use_tls, root);
    ApplyHubRotateHttpBody(resp.body, root);
    resp.ok = true;
    return;
  }
  if (path == "/v1/site_epoch") {
    // Rotate may change enroll.hub.pub before epoch verify under the new key.
    SyncHubTrustFromHub(ep, use_tls, root);
    resp.body = HttpGetHub(ep, path, max_bytes, use_tls, root);
    ApplySiteEpochHttpBody(resp.body, root);
    resp.ok = true;
    return;
  }
  SyncHubTrustFromHub(ep, use_tls, root);
  resp.body = HttpGetHub(ep, path, max_bytes, use_tls, root);
  resp.ok = true;
}

void HandleWifiStatus(const plna::ipc::BackendRequest&,
                      const fs::path&,
                      plna::ipc::Response& resp) {
  const bool nm = NmcliPresent();
  auto ifaces = plna::hal::ListNetworkInterfaces();
  std::string wlan_state = "absent";
  for (const auto& i : ifaces) {
    if (i.value("type", "") == "wifi") {
      wlan_state = i.value("operstate", "unknown");
      break;
    }
  }
  std::string link;
  std::string active;
  size_t trusted_n = 0;
  {
    std::lock_guard lock(g_wifi.mu);
    link = g_wifi.link;
    active = g_wifi.active_ssid;
    trusted_n = g_wifi.trusted.size();
  }
  resp.ok = true;
  resp.body = {
      {"mode", "hal+nmcli"},
      {"link", link},
      {"active_ssid", active},
      {"trusted_count", trusted_n},
      {"wlan_operstate", wlan_state},
      {"ifaces", ifaces},
      {"nmcli", nm},
  };
}

void HandleWifiListTrusted(const plna::ipc::BackendRequest&,
                           const fs::path& root,
                           plna::ipc::Response& resp) {
  std::lock_guard lock(g_wifi.mu);
  ReloadWifiProfilesLocked(root);
  nlohmann::json redacted = nlohmann::json::array();
  for (const auto& p : g_wifi.trusted) {
    nlohmann::json row = p;
    row.erase("psk");
    redacted.push_back(std::move(row));
  }
  resp.ok = true;
  resp.body = {{"trusted", redacted}};
}

void HandleWifiScan(const plna::ipc::BackendRequest&, const fs::path&, plna::ipc::Response& resp) {
  resp.ok = true;
  resp.body = WifiScanBody();
}

void HandleWifiConnectTrusted(const plna::ipc::BackendRequest& req,
                              const fs::path& root,
                              plna::ipc::Response& resp) {
  const std::string ssid = req.body.at("ssid").get<std::string>();
  if (!SsidSafe(ssid)) {
    resp.ok = false;
    resp.error = "DENIED: invalid ssid";
    return;
  }
  if (req.body.contains("psk")) {
    resp.ok = false;
    resp.error = "DENIED: psk from caller";
    return;
  }
  std::string psk;
  bool trusted = false;
  {
    std::lock_guard lock(g_wifi.mu);
    ReloadWifiProfilesLocked(root);
    for (const auto& p : g_wifi.trusted) {
      if (p.value("ssid", "") != ssid)
        continue;
      trusted = true;
      if (p.contains("psk") && p["psk"].is_string()) {
        psk = p["psk"].get<std::string>();
      }
      break;
    }
  }
  if (!trusted) {
    resp.ok = false;
    resp.error = "ssid not in trusted profiles";
    explicit_bzero(psk.data(), psk.size());
    return;
  }
  if (psk.size() > 63) {
    resp.ok = false;
    resp.error = "DENIED: invalid psk";
    explicit_bzero(psk.data(), psk.size());
    return;
  }
  if (NmcliPresent()) {
    std::string detail;
    if (!WifiAssociateNmcli(ssid, psk, &detail)) {
      resp.ok = false;
      resp.error = detail.empty() ? "nmcli connect failed" : detail;
      explicit_bzero(psk.data(), psk.size());
      return;
    }
    std::lock_guard lock(g_wifi.mu);
    g_wifi.active_ssid = ssid;
    g_wifi.link = "wifi";
    SaveWifiProfiles(root);
    resp.ok = true;
    resp.body = {{"connected", true}, {"ssid", ssid}, {"link", "wifi"}, {"source", "nmcli"}};
    explicit_bzero(psk.data(), psk.size());
    return;
  }
  if (DemoModeExact()) {
    std::lock_guard lock(g_wifi.mu);
    g_wifi.active_ssid = ssid;
    g_wifi.link = "stub-wifi";
    SaveWifiProfiles(root);
    resp.ok = true;
    resp.body = {
        {"connected", true}, {"ssid", ssid}, {"link", "stub-wifi"}, {"source", "stub-demo"}};
    explicit_bzero(psk.data(), psk.size());
    return;
  }
  resp.ok = false;
  resp.error = "DENIED: nmcli unavailable";
  explicit_bzero(psk.data(), psk.size());
}

void HandleWifiForget(const plna::ipc::BackendRequest&,
                      const fs::path& root,
                      plna::ipc::Response& resp) {
  const bool had_nm = NmcliPresent();
  if (had_nm)
    WifiDisconnectNmcliBestEffort();
  std::lock_guard lock(g_wifi.mu);
  g_wifi.active_ssid.clear();
  g_wifi.link = "offline";
  SaveWifiProfiles(root);
  resp.ok = true;
  resp.body = {{"forgotten", true},
               {"link", g_wifi.link},
               {"active_ssid", g_wifi.active_ssid},
               {"radio", had_nm ? "nmcli" : "offline"}};
}

void HandleWifiFailover(const plna::ipc::BackendRequest&,
                        const fs::path& root,
                        plna::ipc::Response& resp) {
  std::lock_guard lock(g_wifi.mu);
  g_wifi.link = "stub-cellular";
  SaveWifiProfiles(root);
  resp.ok = true;
  resp.body = {{"link", g_wifi.link},
               {"active_ssid", g_wifi.active_ssid},
               {"failover", true},
               {"note", "policy flag; modem path not driven"}};
}

const std::unordered_map<std::string, NetdMethodFn>& NetdMethodTable() {
  static const std::unordered_map<std::string, NetdMethodFn> kTable = {
      {"status", HandleStatus},
      {"ifaces", HandleIfaces},
      {"resolve", HandleResolve},
      {"http_get", HandleHttpGet},
      {"http_get_hub", HandleHttpGetHub},
      {"wifi_status", HandleWifiStatus},
      {"wifi_list_trusted", HandleWifiListTrusted},
      {"wifi_scan", HandleWifiScan},
      {"wifi_connect_trusted", HandleWifiConnectTrusted},
      {"wifi_forget", HandleWifiForget},
      {"wifi_failover", HandleWifiFailover},
  };
  return kTable;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req, const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    const auto& table = NetdMethodTable();
    const auto it = table.find(req.method);
    if (it == table.end()) {
      resp.ok = false;
      resp.error = "unknown method";
      return resp;
    }
    it->second(req, root, resp);
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
  }
  fs::create_directories(root / "run" / "plna-ipc");
  fs::create_directories(root / "data" / "system");
  LoadWifiProfiles(root);
  const auto sock = (root / "run" / "plna-ipc" / "netd.sock").string();
  if (const int den = plna::ipc::RefuseScaffoldIpcSecret("netd"))
    return den;

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "netd: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "netd: listening on " << sock
            << (NmcliPresent() ? " (wifi=nmcli)" : " (wifi=no-nmcli)") << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop)
        break;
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
      if (!plna::ipc::AuthorizeBrokerClient(cfd, req, &resp)) {
        // deny already in resp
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

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "netd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i)
    args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve")
      return CmdServe(args);
    std::cerr << "netd serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "netd: " << ex.what() << "\n";
    return 1;
  }
}
