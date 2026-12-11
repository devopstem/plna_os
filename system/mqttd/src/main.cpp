#include <arpa/inet.h>
#include <csignal>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) {
  g_stop = 1;
}

// System MQTT plane for ESP32 venue devices. Apps never open MQTT sockets.
struct MqttState {
  std::mutex mu;
  std::unordered_set<std::string> allow_topics;
  std::deque<nlohmann::json> outbox;
  std::deque<nlohmann::json> inbox;  // simulated device telemetry
};

MqttState g_mqtt;

void SeedAllowList() {
  g_mqtt.allow_topics = {
      "plna/club/lights/#",
      "plna/club/door/#",
      "plna/home/hvac/#",
      "plna/store/sensors/#",
  };
}

nlohmann::json ProbeLocalBroker(const std::string& host, int port) {
  nlohmann::json j{{"host", host}, {"port", port}, {"reachable", false}};
  // Fail closed: only literal loopback; never leave sin_addr as 0.0.0.0.
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  if (host != "127.0.0.1" && host != "localhost") {
    return j;
  }
  if (::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1)
    return j;
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return j;
  timeval tv{};
  tv.tv_sec = 0;
  tv.tv_usec = 300000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
    j["reachable"] = true;
  }
  ::close(fd);
  return j;
}

bool TopicAllowed(const std::string& topic) {
  for (const auto& pat : g_mqtt.allow_topics) {
    if (pat.size() >= 2 && pat.substr(pat.size() - 2) == "/#") {
      const auto prefix = pat.substr(0, pat.size() - 1);  // keep trailing /
      if (topic.rfind(prefix, 0) == 0)
        return true;
    } else if (pat == topic) {
      return true;
    }
  }
  return false;
}

plna::ipc::Response HandleStatus(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  std::lock_guard lock(g_mqtt.mu);
  resp.ok = true;
  resp.body = {
      {"service", "mqttd"},
      {"version", 2},
      {"mode", "broker-stub+probe"},
      {"allow_topics", g_mqtt.allow_topics.size()},
      {"outbox", g_mqtt.outbox.size()},
      {"local_broker", ProbeLocalBroker("127.0.0.1", 1883)},
      {"methods",
       {"status", "list_allow", "publish", "simulate_telemetry", "poll", "probe_broker"}},
  };
  return resp;
}

plna::ipc::Response HandleProbeBroker(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  // Localhost-only: no arbitrary TCP probe (SSRF sibling).
  const auto host = req.body.value("host", "127.0.0.1");
  const int port = req.body.value("port", 1883);
  if (host != "127.0.0.1" && host != "::1" && host != "localhost") {
    resp.ok = false;
    resp.error = "probe_broker host must be localhost";
  } else if (port < 1 || port > 65535) {
    resp.ok = false;
    resp.error = "invalid port";
  } else {
    resp.ok = true;
    resp.body = ProbeLocalBroker(host, port);
  }
  return resp;
}

plna::ipc::Response HandleListAllow(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  std::lock_guard lock(g_mqtt.mu);
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& t : g_mqtt.allow_topics)
    arr.push_back(t);
  resp.ok = true;
  resp.body = {{"topics", arr}};
  return resp;
}

plna::ipc::Response HandlePublish(const plna::ipc::BackendRequest& req, const fs::path& log_path) {
  plna::ipc::Response resp;
  resp.id = req.id;
  const std::string topic = req.body.at("topic").get<std::string>();
  nlohmann::json msg = {
      {"topic", topic},
      {"payload", req.body.value("payload", nlohmann::json::object())},
      {"package", req.package},
      {"qos", req.body.value("qos", 0)},
  };
  {
    std::lock_guard lock(g_mqtt.mu);
    if (!TopicAllowed(topic)) {
      resp.ok = false;
      resp.error = "topic not on allow-list";
      return resp;
    }
    g_mqtt.outbox.push_front(msg);
    while (g_mqtt.outbox.size() > 64)
      g_mqtt.outbox.pop_back();
  }
  {
    std::ofstream out(log_path, std::ios::app);
    out << req.package << " PUB " << topic << "\n";
  }
  std::cout << "mqttd: PUB [" << req.package << "] " << topic << std::endl;
  resp.ok = true;
  resp.body = {{"published", true}, {"topic", topic}, {"mode", "stub"}};
  return resp;
}

plna::ipc::Response HandleSimulateTelemetry(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  const std::string topic = req.body.value("topic", "plna/club/lights/room1/state");
  if (!TopicAllowed(topic)) {
    resp.ok = false;
    resp.error = "topic not on allow-list";
    return resp;
  }
  nlohmann::json msg = {
      {"topic", topic},
      {"payload", req.body.value("payload", nlohmann::json{{"on", true}, {"bri", 80}})},
      {"source", "esp32-sim"},
      {"package", req.package},
  };
  std::lock_guard lock(g_mqtt.mu);
  g_mqtt.inbox.push_front(msg);
  while (g_mqtt.inbox.size() > 64)
    g_mqtt.inbox.pop_back();
  resp.ok = true;
  resp.body = {{"queued", true}, {"topic", topic}};
  return resp;
}

plna::ipc::Response HandlePoll(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  std::lock_guard lock(g_mqtt.mu);
  nlohmann::json msgs = nlohmann::json::array();
  for (const auto& m : g_mqtt.inbox) {
    const auto pkg = m.value("package", "");
    // Package-scoped inbox: only own messages (sims must set package).
    if (pkg == req.package)
      msgs.push_back(m);
  }
  resp.ok = true;
  resp.body = {{"messages", msgs}};
  return resp;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req, const fs::path& log_path) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status")
      return HandleStatus(req);
    if (req.method == "probe_broker")
      return HandleProbeBroker(req);
    if (req.method == "list_allow")
      return HandleListAllow(req);
    if (req.method == "publish")
      return HandlePublish(req, log_path);
    if (req.method == "simulate_telemetry")
      return HandleSimulateTelemetry(req);
    if (req.method == "poll")
      return HandlePoll(req);
    resp.ok = false;
    resp.error = "unknown method";
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
  }
  SeedAllowList();
  fs::create_directories(root / "run" / "plna-ipc");
  fs::create_directories(root / "data" / "system");
  const auto log_path = root / "data" / "system" / "mqtt.log";
  const auto sock = (root / "run" / "plna-ipc" / "mqttd.sock").string();
  if (const int den = plna::ipc::RefuseScaffoldIpcSecret("mqttd"))
    return den;

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "mqttd: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "mqttd: listening on " << sock << " (ESP32 topic allow-list stub)" << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop)
        break;
      continue;
    }
    std::string raw;
    plna::ipc::Response resp;
    if (!plna::ipc::ReadFrame(cfd, raw)) {
      plna::ipc::CloseFd(cfd);
      continue;
    }
    try {
      auto req = plna::ipc::ParseBackendRequest(raw);
      if (!plna::ipc::AuthorizeBrokerClient(cfd, req, &resp)) {
        // deny already in resp
      } else {
        resp = Handle(req, log_path);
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
    std::cerr << "mqttd serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i)
    args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve")
      return CmdServe(args);
    std::cerr << "mqttd serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "mqttd: " << ex.what() << "\n";
    return 1;
  }
}
