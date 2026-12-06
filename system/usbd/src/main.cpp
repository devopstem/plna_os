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

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      auto usb = plna::hal::ListUsbDevices();
      resp.ok = true;
      resp.body = {{"service", "usbd"},
                   {"version", 2},
                   {"hal", usb.empty() ? "stub-catalog" : "sysfs"},
                   {"sysfs_devices", usb.size()},
                   {"methods",
                    {"status", "list_devices", "read_scale", "print_receipt",
                     "hal_usb"}}};
    } else if (req.method == "hal_usb" || req.method == "list_devices") {
      auto usb = plna::hal::ListUsbDevices();
      nlohmann::json devices = nlohmann::json::array();
      // Always expose mediated retail class stubs + real sysfs enumeration.
      devices.push_back({{"id", "fiscal-0"},
                         {"class", "fiscal"},
                         {"path", "usb://mediated/fiscal0"},
                         {"online", true},
                         {"mediated", true}});
      devices.push_back({{"id", "scale-0"},
                         {"class", "scale"},
                         {"path", "usb://mediated/scale0"},
                         {"online", true},
                         {"mediated", true}});
      devices.push_back({{"id", "printer-0"},
                         {"class", "printer"},
                         {"path", "usb://mediated/printer0"},
                         {"online", true},
                         {"mediated", true}});
      for (auto& u : usb) {
        u["class"] = "raw-sysfs";
        devices.push_back(u);
      }
      resp.ok = true;
      resp.body = {{"devices", devices}, {"hal_count", usb.size()}};
    } else if (req.method == "read_scale") {
      resp.ok = true;
      resp.body = {{"device", req.body.value("id", "scale-0")},
                   {"kg", 1.250},
                   {"stable", true},
                   {"mode", "stub-class"},
                   {"note", "map to real scale HID via allow-list later"}};
    } else if (req.method == "print_receipt") {
      const auto text = req.body.value("text", std::string("(empty)"));
      std::cout << "usbd: PRINT [" << req.package << "] " << text << std::endl;
      resp.ok = true;
      resp.body = {{"printed", true}, {"bytes", text.size()}, {"mode", "stub-class"}};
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
  const auto sock = (root / "run" / "plna-ipc" / "usbd.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "usbd: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  const auto n = plna::hal::ListUsbDevices().size();
  std::cout << "usbd: listening on " << sock << " (sysfs usb=" << n << ")\n";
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
    std::cerr << "usbd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
