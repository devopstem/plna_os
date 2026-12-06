#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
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

struct InputState {
  std::mutex mu;
  int max_touch_points = 10;
  double calib_scale_x = 1.0;
  double calib_scale_y = 1.0;
  bool calibrated = false;
};

InputState g_in;

void Load(const fs::path& root) {
  const auto p = root / "data" / "system" / "input_calib.json";
  if (!fs::exists(p)) return;
  std::ifstream in(p);
  auto j = nlohmann::json::parse(in);
  g_in.calib_scale_x = j.value("scale_x", 1.0);
  g_in.calib_scale_y = j.value("scale_y", 1.0);
  g_in.calibrated = j.value("calibrated", false);
  g_in.max_touch_points = j.value("max_touch_points", 10);
}

void Save(const fs::path& root) {
  nlohmann::json j{{"scale_x", g_in.calib_scale_x},
                   {"scale_y", g_in.calib_scale_y},
                   {"calibrated", g_in.calibrated},
                   {"max_touch_points", g_in.max_touch_points}};
  fs::create_directories(root / "data" / "system");
  std::ofstream out(root / "data" / "system" / "input_calib.json");
  out << j.dump(2) << "\n";
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_in.mu);
      auto nodes = plna::hal::ListInputDevices();
      resp.ok = true;
      resp.body = {{"service", "inputd"},
                   {"version", 2},
                   {"max_touch_points", g_in.max_touch_points},
                   {"calibrated", g_in.calibrated},
                   {"hal_nodes", nodes},
                   {"methods", {"status", "get_calib", "set_calib", "list_nodes"}}};
    } else if (req.method == "list_nodes") {
      resp.ok = true;
      resp.body = {{"nodes", plna::hal::ListInputDevices()}, {"hal", "sysfs"}};
    } else if (req.method == "get_calib") {
      std::lock_guard lock(g_in.mu);
      resp.ok = true;
      resp.body = {{"scale_x", g_in.calib_scale_x},
                   {"scale_y", g_in.calib_scale_y},
                   {"calibrated", g_in.calibrated}};
    } else if (req.method == "set_calib") {
      std::lock_guard lock(g_in.mu);
      g_in.calib_scale_x = req.body.value("scale_x", 1.0);
      g_in.calib_scale_y = req.body.value("scale_y", 1.0);
      g_in.calibrated = true;
      Save(root);
      resp.ok = true;
      resp.body = {{"calibrated", true}};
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
  Load(root);
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "inputd.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "inputd: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "inputd: listening on " << sock << " (multitouch calib stub)\n";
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
        resp = Handle(req, root);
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
    std::cerr << "inputd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
