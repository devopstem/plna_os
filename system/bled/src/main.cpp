#include <sys/socket.h>

#include <csignal>
#include <cmath>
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

// Indoor positioning stub for Smart Planogram — no real BLE stack yet.
struct Beacon {
  std::string uuid;
  int major = 0;
  int minor = 0;
  double rssi = -70.0;
  std::string label;
};

struct BleState {
  std::mutex mu;
  bool scanning = false;
  std::vector<Beacon> beacons;
};

BleState g_ble;

void SeedBeacons() {
  g_ble.beacons = {
      {"PLNA-STORE-UUID", 1, 101, -58.0, "aisle-1"},
      {"PLNA-STORE-UUID", 1, 102, -67.0, "aisle-2"},
      {"PLNA-STORE-UUID", 1, 103, -72.0, "aisle-3"},
      {"PLNA-CLUB-UUID", 2, 1, -61.0, "club-entrance"},
  };
}

nlohmann::json Nearest() {
  const Beacon* best = nullptr;
  for (const auto& b : g_ble.beacons) {
    if (!best || b.rssi > best->rssi) best = &b;
  }
  if (!best) return nlohmann::json::object();
  // Crude distance estimate from RSSI (stub).
  const double dist = std::pow(10.0, (-59.0 - best->rssi) / 20.0);
  return {
      {"uuid", best->uuid},
      {"major", best->major},
      {"minor", best->minor},
      {"label", best->label},
      {"rssi", best->rssi},
      {"approx_meters", dist},
  };
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_ble.mu);
      resp.ok = true;
      resp.body = {
          {"service", "bled"},
          {"version", 2},
          {"mode", "ibeacon-stub+hal"},
          {"scanning", g_ble.scanning},
          {"beacon_count", g_ble.beacons.size()},
          {"hal", plna::hal::ProbeBluetooth()},
          {"methods",
           {"status", "scan_start", "scan_stop", "list_beacons", "nearest"}},
      };
    } else if (req.method == "scan_start") {
      std::lock_guard lock(g_ble.mu);
      g_ble.scanning = true;
      resp.ok = true;
      resp.body = {{"scanning", true}};
    } else if (req.method == "scan_stop") {
      std::lock_guard lock(g_ble.mu);
      g_ble.scanning = false;
      resp.ok = true;
      resp.body = {{"scanning", false}};
    } else if (req.method == "list_beacons") {
      std::lock_guard lock(g_ble.mu);
      nlohmann::json arr = nlohmann::json::array();
      for (const auto& b : g_ble.beacons) {
        arr.push_back({{"uuid", b.uuid},
                       {"major", b.major},
                       {"minor", b.minor},
                       {"rssi", b.rssi},
                       {"label", b.label}});
      }
      resp.ok = true;
      resp.body = {{"scanning", g_ble.scanning}, {"beacons", arr}};
    } else if (req.method == "nearest") {
      std::lock_guard lock(g_ble.mu);
      resp.ok = true;
      resp.body = {{"nearest", Nearest()},
                   {"note", "indoor Planogram position — no GPS"}};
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
  SeedBeacons();
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "bled.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "bled: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "bled: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "bled: listening on " << sock << " (iBeacon stub)" << std::endl;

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
  if (argc < 2) {
    std::cerr << "bled serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "bled serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "bled: " << ex.what() << "\n";
    return 1;
  }
}
