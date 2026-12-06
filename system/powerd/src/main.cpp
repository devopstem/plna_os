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

struct PowerState {
  std::mutex mu;
  bool gps_allowed = true;
  bool wake_word_kept = true;
  std::string mode = "normal";
};

PowerState g_pwr;

void RefreshBattery(nlohmann::json& body) {
  const auto b = plna::hal::ProbeBattery();
  body["present"] = b.present;
  body["hal"] = b.source;
  body["charging"] = b.charging;
  // Never invent a percent — clients must read present first.
  if (b.present) {
    body["pct"] = b.pct;
    body["status"] = b.status.empty() ? "Unknown" : b.status;
    body["supply"] = b.name.empty() ? "battery" : b.name;
  } else {
    body["status"] = "absent";
    body["supply"] = "none";
  }
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status" || req.method == "battery") {
      std::lock_guard lock(g_pwr.mu);
      resp.ok = true;
      resp.body = {{"service", "powerd"},
                   {"version", 2},
                   {"mode", g_pwr.mode},
                   {"wake_word_kept", g_pwr.wake_word_kept}};
      RefreshBattery(resp.body);
      if (req.method == "status") {
        resp.body["methods"] = {"status", "battery", "set_saver", "hints"};
      }
    } else if (req.method == "set_saver") {
      const bool on = req.body.value("enabled", true);
      std::lock_guard lock(g_pwr.mu);
      g_pwr.mode = on ? "saver" : "normal";
      g_pwr.gps_allowed = !on;
      g_pwr.wake_word_kept = true;
      resp.ok = true;
      resp.body = {{"mode", g_pwr.mode},
                   {"gps_allowed", g_pwr.gps_allowed},
                   {"wake_word_kept", g_pwr.wake_word_kept}};
    } else if (req.method == "hints") {
      std::lock_guard lock(g_pwr.mu);
      resp.ok = true;
      resp.body = {{"dim_display", g_pwr.mode == "saver"},
                   {"stop_gnss", !g_pwr.gps_allowed},
                   {"keep_voiced_wake", g_pwr.wake_word_kept}};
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
  const auto sock = (root / "run" / "plna-ipc" / "powerd.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "powerd: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  const auto b = plna::hal::ProbeBattery();
  std::cout << "powerd: listening on " << sock << " (hal=" << b.source;
  if (b.present) std::cout << " " << b.name << " " << b.pct << "%";
  std::cout << ")\n";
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
    std::cerr << "powerd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
