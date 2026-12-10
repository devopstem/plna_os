#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static void Require(bool ok, const char* msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

static std::int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

static plna::ipc::Response CallNetd(const fs::path& sock, const std::string& method,
                                    const nlohmann::json& body) {
  const int fd = plna::ipc::ConnectUnix(sock.string());
  Require(fd >= 0, "connect netd");
  plna::ipc::BackendRequest req;
  req.id = "t1";
  req.package = "com.plna.test.netd";
  req.method = method;
  req.body = body;
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
  Require(plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req)), "write");
  std::string raw;
  Require(plna::ipc::ReadFrame(fd, raw), "read");
  plna::ipc::CloseFd(fd);
  return plna::ipc::ParseResponse(raw);
}

int main() {
  const char* netd_env = std::getenv("PLNA_NETD_BIN");
  const fs::path netd =
      netd_env ? fs::path(netd_env) : fs::path("system/netd/netd");
  if (!fs::exists(netd)) {
    std::cerr << "SKIP: netd missing\n";
    return 77;
  }

  Require(plna::ipc::RequiredPermission("plna.service.netd/v1", "http_get_hub")
              .has_value(),
          "capability map http_get_hub");

  plna::test::PrivateTmpDir tmpdir("plna-netd-hub");
  const fs::path tmp = tmpdir.path;
  const fs::path root = tmp / "sys";
  fs::create_directories(root / "run" / "plna-ipc");
  fs::create_directories(root / "data" / "system");

  const auto sock = root / "run" / "plna-ipc" / "netd.sock";
  const pid_t pid = ::fork();
  Require(pid >= 0, "fork");
  if (pid == 0) {
    std::string bin = netd.string();
    std::string rt = root.string();
    char* argv[] = {bin.data(), const_cast<char*>("serve"),
                    const_cast<char*>("--root"), rt.data(), nullptr};
    ::execv(argv[0], argv);
    _exit(127);
  }
  for (int i = 0; i < 50 && !fs::exists(sock); ++i) usleep(20000);
  Require(fs::exists(sock), "netd sock");

  auto Err = [](const plna::ipc::Response& r) {
    return r.error.value_or("");
  };

  // Unenrolled → deny
  {
    auto r = CallNetd(sock, "http_get_hub", {{"path", "/v1/catalog"}});
    Require(!r.ok, "unenrolled deny");
    Require(Err(r).find("enroll") != std::string::npos ||
                Err(r).find("DENIED") != std::string::npos,
            "unenrolled error text");
  }

  // Generic http_get still blocks RFC1918
  {
    auto r = CallNetd(sock, "http_get",
                      {{"host", "192.168.1.10"}, {"path", "/"}, {"port", 8743}});
    Require(!r.ok, "http_get rfc1918 deny");
  }

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  const auto pub = tmp / "hub.pub";
  {
    std::ofstream o(pub, std::ios::binary);
    o.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
  }
  auto draft = plna::catalog::MakeEnrollDraft("club.room", "neon", "vip-12", "VIP",
                                             Now() + 86400);
  draft["nonce"] = std::string(32, 'a');
  draft["hub"] = {{"id", "neon-hub"},
                  {"ipv4", "127.0.0.1"},
                  {"port", 8743}};
  Require(plna::catalog::SignEnrollProfile(draft, kp.private_key), "sign loopback");
  {
    std::ofstream o(root / "data" / "system" / "enroll.json");
    o << draft.dump(2);
  }
  fs::copy_file(pub, root / "data" / "system" / "enroll.hub.pub");

  // Loopback hub address blocked even if signed
  {
    auto r = CallNetd(sock, "http_get_hub", {{"path", "/v1/catalog"}});
    Require(!r.ok, "loopback hub deny");
    Require(Err(r).find("address blocked") != std::string::npos ||
                Err(r).find("DENIED") != std::string::npos,
            "loopback error");
  }

  // Valid RFC1918 hub in enroll — destination mismatch checked without connect.
  draft["hub"] = {{"id", "neon-hub"},
                  {"ipv4", "192.168.1.10"},
                  {"port", 8743}};
  Require(plna::catalog::SignEnrollProfile(draft, kp.private_key), "sign lan");
  {
    std::ofstream o(root / "data" / "system" / "enroll.json");
    o << draft.dump(2);
  }
  {
    auto r = CallNetd(sock, "http_get_hub",
                      {{"path", "/v1/catalog"}, {"host", "evil.example"}});
    Require(!r.ok, "mismatch deny");
    Require(Err(r).find("mismatch") != std::string::npos, "mismatch text");
  }
  // Wrong port also mismatch (still no connect).
  {
    auto r = CallNetd(sock, "http_get_hub",
                      {{"path", "/v1/catalog"}, {"port", 1}});
    Require(!r.ok, "port mismatch deny");
    Require(Err(r).find("mismatch") != std::string::npos, "port mismatch text");
  }

  // No pin and no data/system/hub.tls.crt → DENIED before connect.
  {
    auto r = CallNetd(sock, "http_get_hub", {{"path", "/v1/catalog"}});
    Require(!r.ok, "tls trust missing deny");
    Require(Err(r).find("tls") != std::string::npos, "tls trust text");
  }
  // Body cannot downgrade to anonymous TLS (connect still skipped).
  {
    auto r = CallNetd(sock, "http_get_hub",
                      {{"path", "/v1/catalog"}, {"tls", false}});
    Require(!r.ok, "tls downgrade deny");
    Require(Err(r).find("tls") != std::string::npos ||
                Err(r).find("plaintext") != std::string::npos,
            "downgrade text");
  }
  // Arbitrary hub paths are denied (catalog/pkgs only).
  {
    auto r = CallNetd(sock, "http_get_hub", {{"path", "/secret"}});
    Require(!r.ok, "path allowlist deny");
    Require(Err(r).find("path") != std::string::npos ||
                Err(r).find("blocked") != std::string::npos,
            "path allowlist text");
  }
  // Malformed signed pin fails closed. Connect is not attempted.
  draft["hub"]["tls_pin_sha256"] = "not-a-pin";
  Require(plna::catalog::SignEnrollProfile(draft, kp.private_key), "sign bad pin");
  {
    std::ofstream o(root / "data" / "system" / "enroll.json");
    o << draft.dump(2);
  }
  {
    auto r = CallNetd(sock, "http_get_hub", {{"path", "/v1/catalog"}});
    Require(!r.ok, "bad pin deny");
    Require(Err(r).find("pin") != std::string::npos, "bad pin text");
  }

  ::kill(pid, SIGKILL);
  int st = 0;
  ::waitpid(pid, &st, 0);
  std::cout << "test_netd_hub OK\n";
  return 0;
}
