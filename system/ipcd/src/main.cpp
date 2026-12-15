#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

#include "plna/catalog/enroll_bind.hpp"
#include "plna/harden/policy.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/client.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;

void OnSignal(int) {
  g_stop = 1;
}

void Usage() {
  std::cerr << "ipcd — Zero Trust IPC router\n"
            << "  ipcd serve --root <sysroot> [--secret <s>]\n"
            << "  ipcd call  --root <sysroot> --token <tok> --service <svc> "
               "--method <m> --need-perm <p> [--body <json>]\n";
}

std::string ServiceSocket(const fs::path& root, const std::string& service) {
  static const std::unordered_map<std::string, std::string> kMap = {
      {"plna.service.datad/v1", "datad.sock"},
      {"plna.service.notifd/v1", "notifd.sock"},
      {"plna.service.netd/v1", "netd.sock"},
      {"plna.service.camerad/v1", "camerad.sock"},
      {"plna.service.voiced/v1", "voiced.sock"},
      {"plna.service.aid/v1", "aid.sock"},
      {"plna.service.bled/v1", "bled.sock"},
      {"plna.service.mqttd/v1", "mqttd.sock"},
      {"plna.service.iotd/v1", "iotd.sock"},
      {"plna.service.gpiod/v1", "gpiod.sock"},
      {"plna.service.usbd/v1", "usbd.sock"},
      {"plna.service.powerd/v1", "powerd.sock"},
      {"plna.service.locd/v1", "locd.sock"},
      {"plna.service.audiod/v1", "audiod.sock"},
      {"plna.service.inputd/v1", "inputd.sock"},
      {"plna.service.updated/v1", "updated.sock"},
      {"plna.service.stored/v1", "stored.sock"},
      {"plna.service.securityd/v1", "securityd.sock"},
  };
  const auto it = kMap.find(service);
  if (it == kMap.end())
    return {};
  return (root / "run" / "plna-ipc" / it->second).string();
}

plna::ipc::Response ForwardToBackend(const fs::path& root,
                                     const plna::ipc::Request& req,
                                     const plna::ipc::CapabilityToken& claims,
                                     std::string_view secret) {
  const auto sock = ServiceSocket(root, req.service);
  if (sock.empty()) {
    return plna::ipc::Response{
        .id = req.id,
        .ok = false,
        .error = "unknown service: " + req.service,
    };
  }

  plna::ipc::BackendRequest be{
      .id = req.id,
      .package = claims.package,
      .method = req.method,
      .gateway = plna::ipc::MintBackendGateway(req.id, claims.package, req.method, secret),
      .body = req.body,
  };

  const int fd = plna::ipc::ConnectUnix(sock);
  if (fd < 0) {
    return plna::ipc::Response{
        .id = req.id,
        .ok = false,
        .error = "backend unavailable: " + req.service,
    };
  }
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(be))) {
    plna::ipc::CloseFd(fd);
    return plna::ipc::Response{.id = req.id, .ok = false, .error = "backend write failed"};
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return plna::ipc::Response{.id = req.id, .ok = false, .error = "backend read failed"};
  }
  plna::ipc::CloseFd(fd);
  return plna::ipc::ParseResponse(raw);
}

void HandleClient(int cfd, const fs::path& root, std::string_view secret) {
  std::string raw;
  if (!plna::ipc::ReadFrame(cfd, raw)) {
    plna::ipc::CloseFd(cfd);
    return;
  }

  plna::ipc::Response resp;
  try {
    auto req = plna::ipc::ParseRequest(raw);
    resp.id = req.id;

    plna::ipc::CapabilityToken claims;
    const auto required = plna::ipc::RequiredPermission(req.service, req.method);
    if (!plna::ipc::VerifyToken(req.token, secret, claims)) {
      resp.ok = false;
      resp.error = "DENIED: invalid or expired token";
    } else if (claims.package.empty()) {
      resp.ok = false;
      resp.error = "DENIED: empty package identity";
    } else if (req.service.rfind("plna.service.", 0) != 0) {
      resp.ok = false;
      resp.error = "DENIED: service namespace";
    } else if (!plna::ipc::AudienceAllows(claims.audience, req.service)) {
      resp.ok = false;
      resp.error = "DENIED: audience mismatch";
    } else if (!required) {
      resp.ok = false;
      resp.error = "DENIED: unknown method " + req.service + "#" + req.method;
    } else if (!req.need_perm.empty() && req.need_perm != *required) {
      // Client may pass need_perm for clarity, but cannot under-claim.
      resp.ok = false;
      resp.error = "DENIED: need_perm must be " + *required;
    } else if (!plna::ipc::TokenAllows(claims, *required)) {
      resp.ok = false;
      resp.error = "DENIED: missing permission " + *required;
    } else if (plna::harden::PermissionRequiresPersistedEnroll(*required)) {
      const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
      plna::catalog::EnrollBind bind;
      const auto ev = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
      if (!ev.ok) {
        resp.ok = false;
        resp.error = "DENIED: enroll re-verify: " + ev.error;
      } else if (!bind.present) {
        resp.ok = false;
        resp.error = "DENIED: enroll required for " + *required;
      } else if (plna::harden::IsOemRestrictedPermission(*required)) {
        std::cerr << "ipcd: OEM-restricted call package=" << claims.package << " perm=" << *required
                  << " svc=" << req.service << std::endl;
        resp = ForwardToBackend(root, req, claims, secret);
        resp.id = req.id;
      } else {
        resp = ForwardToBackend(root, req, claims, secret);
        resp.id = req.id;
      }
    } else if (plna::harden::IsOemRestrictedPermission(*required)) {
      std::cerr << "ipcd: OEM-restricted call package=" << claims.package << " perm=" << *required
                << " svc=" << req.service << std::endl;
      resp = ForwardToBackend(root, req, claims, secret);
      resp.id = req.id;
    } else {
      resp = ForwardToBackend(root, req, claims, secret);
      resp.id = req.id;
    }
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = std::string("bad request: ") + ex.what();
  }

  plna::ipc::WriteFrame(cfd, plna::ipc::SerializeResponse(resp));
  plna::ipc::CloseFd(cfd);
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  std::string secret = plna::ipc::DefaultIpcSecret();
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
  }
  if (!plna::ipc::ScaffoldIpcSecretAllowed(secret)) {
    std::cerr << "ipcd: DENIED default plna-dev-secret "
                 "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
    return 2;
  }
  if (secret == plna::ipc::kScaffoldIpcSecret) {
    std::cerr << "ipcd: WARNING using default plna-dev-secret (PLNA_DEMO=1)\n";
  }

  fs::create_directories(root / "run" / "plna-app-ipc");
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = plna::ipc::DefaultIpcdSocket(root.string());
  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "ipcd: listen failed on " << sock << "\n";
    return 1;
  }

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "ipcd: listening on " << sock << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop)
        break;
      continue;
    }
    HandleClient(cfd, root, secret);
  }

  plna::ipc::CloseFd(lfd);
  fs::remove(sock);
  return 0;
}

int CmdCall(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  std::string token;
  std::string service;
  std::string method;
  std::string need_perm;
  std::string body = "{}";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--token" && i + 1 < args.size())
      token = args[++i];
    else if (args[i] == "--service" && i + 1 < args.size())
      service = args[++i];
    else if (args[i] == "--method" && i + 1 < args.size())
      method = args[++i];
    else if (args[i] == "--need-perm" && i + 1 < args.size())
      need_perm = args[++i];
    else if (args[i] == "--body" && i + 1 < args.size())
      body = args[++i];
  }
  if (token.empty() || service.empty() || method.empty() || need_perm.empty()) {
    Usage();
    return 2;
  }

  plna::ipc::Request req{
      .id = "cli-1",
      .token = token,
      .service = service,
      .method = method,
      .need_perm = need_perm,
      .body = nlohmann::json::parse(body),
  };
  plna::ipc::Client client(plna::ipc::DefaultIpcdSocket(root.string()));
  auto resp = client.Call(req);
  if (!resp.ok) {
    std::cerr << "ipcd call FAILED: " << resp.error.value_or("?") << "\n";
    return 1;
  }
  std::cout << resp.body.dump(2) << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  std::string cmd = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i)
    args.emplace_back(argv[i]);
  try {
    if (cmd == "serve")
      return CmdServe(args);
    if (cmd == "call")
      return CmdCall(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "ipcd: " << ex.what() << "\n";
    return 1;
  }
}
