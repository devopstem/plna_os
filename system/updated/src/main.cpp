#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

#include "plna/ipc/frame.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

struct UpdateState {
  std::mutex mu;
  std::string active_slot = "a";
  std::string pending_slot;
  std::string last_payload;
  std::string state = "IDLE";  // IDLE | VERIFY | WRITE_INACTIVE | SET_SLOT_TRY
};

UpdateState g_up;

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_up.mu);
      resp.ok = true;
      resp.body = {{"service", "updated"},
                   {"version", 1},
                   {"active_slot", g_up.active_slot},
                   {"pending_slot", g_up.pending_slot},
                   {"state", g_up.state},
                   {"methods",
                    {"status", "inspect_payload", "stage", "abort"}}};
    } else if (req.method == "inspect_payload") {
      const auto path = req.body.at("path").get<std::string>();
      const bool exists = fs::exists(path);
      resp.ok = exists;
      if (!exists) {
        resp.error = "payload not found";
      } else {
        resp.body = {{"path", path},
                     {"bytes", fs::file_size(path)},
                     {"format", "plnaimg-stub"},
                     {"note", "ADR-003 OTA; no real flash on host scaffold"}};
      }
    } else if (req.method == "stage") {
      // Simulate A/B write to inactive slot — no disk flash on scaffold.
      const auto path = req.body.value("path", std::string());
      std::lock_guard lock(g_up.mu);
      g_up.state = "WRITE_INACTIVE";
      g_up.last_payload = path;
      g_up.pending_slot = (g_up.active_slot == "a") ? "b" : "a";
      g_up.state = "SET_SLOT_TRY";
      resp.ok = true;
      resp.body = {{"staged", true},
                   {"pending_slot", g_up.pending_slot},
                   {"state", g_up.state},
                   {"reboot_required", true},
                   {"mode", "stub"}};
    } else if (req.method == "abort") {
      std::lock_guard lock(g_up.mu);
      g_up.pending_slot.clear();
      g_up.state = "IDLE";
      resp.ok = true;
      resp.body = {{"aborted", true}, {"active_slot", g_up.active_slot}};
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
  const auto sock = (root / "run" / "plna-ipc" / "updated.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "updated: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "updated: listening on " << sock << " (A/B OTA stub)\n";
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
    std::cerr << "updated serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
