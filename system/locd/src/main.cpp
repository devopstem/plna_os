#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

#include "plna/hal/sysfs.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

struct LocState {
  std::mutex mu;
  bool fix = true;
  double lat = 53.9045;
  double lon = 27.5615;
  double accuracy_m = 12.0;
  std::string provider = "stub-gnss";
};

LocState g_loc;

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_loc.mu);
      auto nodes = plna::hal::ProbeGnssNodes();
      resp.ok = true;
      resp.body = {{"service", "locd"},
                   {"version", 2},
                   {"provider", nodes.empty() ? g_loc.provider : "stub+gnss-node"},
                   {"fix", g_loc.fix},
                   {"hal_nodes", nodes},
                   {"methods", {"status", "fix", "set_stub_fix"}}};
    } else if (req.method == "fix") {
      std::lock_guard lock(g_loc.mu);
      resp.ok = true;
      resp.body = {{"fix", g_loc.fix},
                   {"lat", g_loc.lat},
                   {"lon", g_loc.lon},
                   {"accuracy_m", g_loc.accuracy_m},
                   {"provider", g_loc.provider},
                   {"note", "outdoor/parking; indoors prefer bled"}};
    } else if (req.method == "set_stub_fix") {
      std::lock_guard lock(g_loc.mu);
      g_loc.lat = req.body.value("lat", g_loc.lat);
      g_loc.lon = req.body.value("lon", g_loc.lon);
      g_loc.accuracy_m = req.body.value("accuracy_m", g_loc.accuracy_m);
      g_loc.fix = true;
      resp.ok = true;
      resp.body = {{"lat", g_loc.lat}, {"lon", g_loc.lon}};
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
  const auto sock = (root / "run" / "plna-ipc" / "locd.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "locd: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "locd: listening on " << sock << " (GNSS stub)\n";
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
      if (!plna::ipc::AcceptBrokerPeer(cfd)) {
        resp.ok = false;
        resp.error = "DENIED: peer not ipcd";
      } else {
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                          req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
      } else {
        resp = Handle(req);
      }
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
  if (argc < 2 || std::string(argv[1]) != "serve") {
    std::cerr << "locd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
