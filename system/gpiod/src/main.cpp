#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "plna/catalog/commands.hpp"
#include "plna/hal/sysfs.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

// Game Club / Pi relay control — apps never touch sysfs GPIO raw.
struct Pin {
  int number = -1;
  std::string name;
  std::string role;  // relay | input | led
  bool value = false;
  bool allow_write = true;
};

struct GpioState {
  std::mutex mu;
  std::unordered_map<int, Pin> pins;
};

GpioState g_gpio;

void SeedPins(const fs::path& root) {
  const auto cfg = root / "data" / "system" / "gpio_pins.json";
  if (fs::exists(cfg)) {
    try {
      std::ifstream in(cfg);
      auto j = nlohmann::json::parse(in);
      for (const auto& p : j.value("pins", nlohmann::json::array())) {
        Pin pin;
        pin.number = p.at("number").get<int>();
        pin.name = p.value("name", "gpio" + std::to_string(pin.number));
        pin.role = p.value("role", "relay");
        pin.allow_write = p.value("allow_write", false);
        pin.value = p.value("value", false);
        g_gpio.pins[pin.number] = pin;
      }
      if (!g_gpio.pins.empty()) return;
    } catch (const std::exception& ex) {
      std::cerr << "gpiod: DENIED gpio_pins.json invalid: " << ex.what()
                << " — using defaults\n";
    }
  }
  g_gpio.pins = {
      {17, Pin{17, "club-lights", "relay", false, true}},
      {27, Pin{27, "club-door", "relay", false, true}},
      {22, Pin{22, "emergency-led", "led", false, true}},
  };
}

plna::ipc::Response SetPin(const plna::ipc::BackendRequest& req, int num,
                           bool value) {
  plna::ipc::Response resp;
  resp.id = req.id;
  std::lock_guard lock(g_gpio.mu);
  auto it = g_gpio.pins.find(num);
  if (it == g_gpio.pins.end()) {
    resp.ok = false;
    resp.error = "unknown pin";
    return resp;
  }
  if (!it->second.allow_write) {
    resp.ok = false;
    resp.error = "pin is read-only";
    return resp;
  }
  it->second.value = value;
  std::string mode = "memory-stub";
  std::string err;
  if (plna::hal::GpioExport(num, err) &&
      plna::hal::GpioSetDirection(num, true, err) &&
      plna::hal::GpioWrite(num, value, err)) {
    mode = "sysfs";
  }
  std::cout << "gpiod: SET gpio" << num << " (" << it->second.name
            << ") = " << (value ? "HIGH" : "LOW") << " by " << req.package
            << " [" << mode << "] cmd=plna.cmd.gpio.write\n";
  resp.ok = true;
  resp.body = {{"number", num},
               {"name", it->second.name},
               {"value", value},
               {"mode", mode},
               {"command", "plna.cmd.gpio.write"},
               {"sysfs_error", err}};
  return resp;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_gpio.mu);
      resp.ok = true;
      resp.body = {
          {"service", "gpiod"},
          {"version", 3},
          {"mode", "catalog+sysfs"},
          {"adr", "ADR-012"},
          {"pins", g_gpio.pins.size()},
          {"hal", plna::hal::ListGpioChips()},
          {"catalog_command", "plna.cmd.gpio.write"},
          {"methods",
           {"status", "list_pins", "get_pin", "set_pin", "gpio.write",
            "invoke"}},
      };
      return resp;
    }
    if (req.method == "list_pins") {
      std::lock_guard lock(g_gpio.mu);
      nlohmann::json arr = nlohmann::json::array();
      for (const auto& [n, p] : g_gpio.pins) {
        arr.push_back({{"number", p.number},
                       {"name", p.name},
                       {"role", p.role},
                       {"value", p.value},
                       {"allow_write", p.allow_write}});
      }
      resp.ok = true;
      resp.body = {{"pins", arr}};
      return resp;
    }
    if (req.method == "get_pin") {
      const int num = req.body.at("number").get<int>();
      std::lock_guard lock(g_gpio.mu);
      const auto it = g_gpio.pins.find(num);
      if (it == g_gpio.pins.end()) {
        resp.ok = false;
        resp.error = "unknown pin";
      } else {
        resp.ok = true;
        resp.body = {{"number", it->second.number},
                     {"name", it->second.name},
                     {"value", it->second.value}};
      }
      return resp;
    }

    const std::string body_cmd =
        req.body.value("command", req.body.value("cmd", ""));
    const auto resolved =
        plna::catalog::ResolveCommandId("gpiod", req.method, body_cmd);
    if (!resolved || *resolved != "plna.cmd.gpio.write") {
      resp.ok = false;
      resp.error = "DENIED: unknown or non-catalog gpio command";
      return resp;
    }
    const int num = req.body.at("number").get<int>();
    const bool value = req.body.contains("value")
                           ? req.body.at("value").get<bool>()
                           : req.body.value("on", false);
    return SetPin(req, num, value);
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
  SeedPins(root);
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "gpiod.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "gpiod: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "gpiod: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "gpiod: listening on " << sock << " (GPIO stub, OEM gated)"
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
    std::cerr << "gpiod serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "gpiod serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "gpiod: " << ex.what() << "\n";
    return 1;
  }
}
