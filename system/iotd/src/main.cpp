#include <sys/socket.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "plna/catalog/commands.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

// Scoped venue devices (light/door/HVAC). Apps never open MQTT/GPIO raw —
// they call catalogued plna.cmd.iot.* via this broker (ADR-012).
struct Device {
  std::string id;
  std::string kind;  // light | door | hvac | relay
  std::string scope;
  nlohmann::json state = nlohmann::json::object();
};

struct IotState {
  std::mutex mu;
  std::unordered_map<std::string, Device> devices;
};

IotState g_iot;

void SeedDevices() {
  g_iot.devices = {
      {"light-main",
       Device{"light-main", "light", "default", {{"on", false}, {"brightness", 0}}}},
      {"door-entry",
       Device{"door-entry", "door", "default", {{"locked", true}}}},
      {"hvac-1",
       Device{"hvac-1", "hvac", "default", {{"mode", "off"}, {"celsius", 22}}}},
  };
}

nlohmann::json ListCatalogMethods() {
  nlohmann::json arr = nlohmann::json::array();
  arr.push_back("status");
  arr.push_back("invoke");
  arr.push_back("list_devices");
  for (const auto& c : plna::catalog::BuiltinCommands()) {
    if (c.broker == "iotd") {
      // short method after plna.cmd.iot.
      const std::string id(c.id);
      const auto pos = id.rfind("plna.cmd.iot.");
      if (pos == 0) arr.push_back(id.substr(std::string("plna.cmd.iot.").size()));
    }
  }
  return arr;
}

plna::ipc::Response ApplyCommand(const std::string& command,
                                 const nlohmann::json& body,
                                 const std::string& package,
                                 const std::string& scope) {
  plna::ipc::Response resp;
  const std::string device_id = body.value("device_id", "");

  std::lock_guard lock(g_iot.mu);

  auto find_dev = [&](const std::string& kind) -> Device* {
    if (!device_id.empty()) {
      auto it = g_iot.devices.find(device_id);
      if (it == g_iot.devices.end()) return nullptr;
      if (it->second.scope != scope) return nullptr;
      if (kind != "relay" && it->second.kind != kind) return nullptr;
      return &it->second;
    }
    Device* hit = nullptr;
    int n = 0;
    for (auto& [_, d] : g_iot.devices) {
      if (d.kind == kind && d.scope == scope) {
        hit = &d;
        ++n;
      }
    }
    if (n != 1) return nullptr;
    return hit;
  };

  if (command == "plna.cmd.iot.light.set") {
    Device* d = find_dev("light");
    if (!d) {
      resp.ok = false;
      resp.error = "unknown light device in scope";
      return resp;
    }
    d->state["on"] = body.value("on", true);
    if (body.contains("brightness")) d->state["brightness"] = body.at("brightness");
    std::cout << "iotd: light.set scope=" << scope << " id=" << d->id
              << " by " << package << "\n";
    resp.ok = true;
    resp.body = {{"command", command}, {"device_id", d->id}, {"state", d->state}};
    return resp;
  }
  if (command == "plna.cmd.iot.light.get") {
    Device* d = find_dev("light");
    if (!d) {
      resp.ok = false;
      resp.error = "unknown light device in scope";
      return resp;
    }
    resp.ok = true;
    resp.body = {{"command", command}, {"device_id", d->id}, {"state", d->state}};
    return resp;
  }
  if (command == "plna.cmd.iot.door.lock" ||
      command == "plna.cmd.iot.door.unlock") {
    Device* d = find_dev("door");
    if (!d) {
      resp.ok = false;
      resp.error = "unknown door device in scope";
      return resp;
    }
    const bool lock_it = (command == "plna.cmd.iot.door.lock");
    d->state["locked"] = lock_it;
    std::cout << "iotd: door." << (lock_it ? "lock" : "unlock")
              << " scope=" << scope << " id=" << d->id << " by " << package
              << "\n";
    resp.ok = true;
    resp.body = {{"command", command},
                 {"device_id", d->id},
                 {"state", d->state},
                 {"reason", body.value("reason", "")}};
    return resp;
  }
  if (command == "plna.cmd.iot.hvac.set") {
    Device* d = find_dev("hvac");
    if (!d) {
      resp.ok = false;
      resp.error = "unknown hvac device in scope";
      return resp;
    }
    if (body.contains("mode")) d->state["mode"] = body.at("mode");
    if (body.contains("celsius")) d->state["celsius"] = body.at("celsius");
    resp.ok = true;
    resp.body = {{"command", command}, {"device_id", d->id}, {"state", d->state}};
    return resp;
  }
  if (command == "plna.cmd.iot.relay.set") {
    Device* d = find_dev("relay");
    if (!d) {
      // Fall back to light as stub relay target when no relay device.
      d = find_dev("light");
    }
    if (!d) {
      resp.ok = false;
      resp.error = "unknown relay device in scope";
      return resp;
    }
    d->state["on"] = body.value("on", false);
    resp.ok = true;
    resp.body = {{"command", command}, {"device_id", d->id}, {"state", d->state}};
    return resp;
  }
  if (command == "plna.cmd.iot.scene.apply") {
    const std::string scene = body.value("scene_id", "");
    if (scene.empty()) {
      resp.ok = false;
      resp.error = "scene_id required";
      return resp;
    }
    // Stub: toggle lights in scope for any scene id.
    for (auto& [_, d] : g_iot.devices) {
      if (d.scope == scope && d.kind == "light") d.state["on"] = true;
    }
    resp.ok = true;
    resp.body = {{"command", command}, {"scope", scope}, {"scene_id", scene}};
    return resp;
  }

  resp.ok = false;
  resp.error = "unhandled catalog command";
  return resp;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_iot.mu);
      resp.ok = true;
      resp.body = {
          {"service", "iotd"},
          {"version", 1},
          {"mode", "catalog-stub"},
          {"adr", "ADR-012"},
          {"devices", g_iot.devices.size()},
          {"methods", ListCatalogMethods()},
      };
      return resp;
    }
    if (req.method == "list_devices") {
      std::lock_guard lock(g_iot.mu);
      nlohmann::json arr = nlohmann::json::array();
      for (const auto& [_, d] : g_iot.devices) {
        arr.push_back({{"id", d.id},
                       {"kind", d.kind},
                       {"scope", d.scope},
                       {"state", d.state}});
      }
      resp.ok = true;
      resp.body = {{"devices", arr}};
      return resp;
    }

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    plna::catalog::EnrollBind bind;
    auto bl = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
    if (!bl.ok) {
      resp.ok = false;
      resp.error = bl.error;
      return resp;
    }
    std::string scope;
    auto sc = plna::catalog::EnforceEnrollScope(
        bind, req.body.value("scope", ""), now, &scope);
    if (!sc.ok) {
      resp.ok = false;
      resp.error = sc.error;
      return resp;
    }
    auto cap = plna::catalog::EnforceEnrollIotCap(bind, scope);
    if (!cap.ok) {
      resp.ok = false;
      resp.error = cap.error;
      return resp;
    }

    const std::string body_cmd =
        req.body.value("command", req.body.value("cmd", ""));
    const auto resolved =
        plna::catalog::ResolveCommandId("iotd", req.method, body_cmd);
    if (!resolved) {
      resp.ok = false;
      resp.error = "DENIED: unknown or non-catalog iot command";
      return resp;
    }
    nlohmann::json body = req.body;
    body["scope"] = scope;
    auto applied = ApplyCommand(*resolved, body, req.package, scope);
    applied.id = req.id;
    return applied;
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
  SeedDevices();
  {
    plna::catalog::EnrollBind bind;
    if (plna::catalog::LoadEnrollBind(root, &bind).ok && bind.present) {
      std::lock_guard lock(g_iot.mu);
      for (auto& [_, d] : g_iot.devices) d.scope = bind.scope;
    }
  }
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "iotd.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "iotd: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "iotd: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "iotd: listening on " << sock
            << " (catalogued plna.cmd.iot.* only)\n";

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

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "iotd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "iotd serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "iotd: " << ex.what() << "\n";
    return 1;
  }
}
