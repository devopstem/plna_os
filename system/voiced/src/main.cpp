#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <deque>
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

// Host scaffold: no raw mic. Wake-word stays "armed"; intents are injected
// via IPC (or later from ASR). Apps never receive PCM.
struct VoiceState {
  std::mutex mu;
  bool wake_armed = true;
  bool listening = false;
  std::string last_transcript;
  std::string last_intent;
  std::deque<nlohmann::json> history;  // capped
};

VoiceState g_voice;

void PushHistory(nlohmann::json entry) {
  g_voice.history.push_front(std::move(entry));
  while (g_voice.history.size() > 32) g_voice.history.pop_back();
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& log_path) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_voice.mu);
      resp.ok = true;
      resp.body = {
          {"service", "voiced"},
          {"version", 1},
          {"mode", "intent-only-stub"},
          {"wake_word_armed", g_voice.wake_armed},
          {"listening", g_voice.listening},
          {"daemon", "PLNA Daemon"},
          {"raw_pcm_to_apps", false},
          {"methods",
           {"status", "listen_start", "listen_stop", "push_intent",
            "last_intent"}},
      };
    } else if (req.method == "listen_start") {
      std::lock_guard lock(g_voice.mu);
      g_voice.listening = true;
      resp.ok = true;
      resp.body = {{"listening", true}, {"source", "system-orb"}};
    } else if (req.method == "listen_stop") {
      std::lock_guard lock(g_voice.mu);
      g_voice.listening = false;
      resp.ok = true;
      resp.body = {{"listening", false}};
    } else if (req.method == "push_intent") {
      // Simulate ASR/NLU result (tests + shell orb). Real mic path later.
      const std::string transcript =
          req.body.value("transcript", std::string());
      const std::string intent =
          req.body.value("intent", "plna.intent.unknown");
      nlohmann::json entry = {
          {"package", req.package},
          {"transcript", transcript},
          {"intent", intent},
          {"slots", req.body.value("slots", nlohmann::json::object())},
      };
      {
        std::lock_guard lock(g_voice.mu);
        g_voice.last_transcript = transcript;
        g_voice.last_intent = intent;
        g_voice.listening = false;
        PushHistory(entry);
      }
      {
        std::ofstream out(log_path, std::ios::app);
        out << req.package << " | " << intent << " | " << transcript << "\n";
      }
      std::cout << "voiced: intent [" << req.package << "] " << intent << " — "
                << transcript << std::endl;
      resp.ok = true;
      resp.body = {{"accepted", true}, {"intent", intent}};
    } else if (req.method == "last_intent") {
      std::lock_guard lock(g_voice.mu);
      resp.ok = true;
      resp.body = {
          {"intent", g_voice.last_intent},
          {"transcript", g_voice.last_transcript},
          {"history_count", g_voice.history.size()},
      };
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
  fs::create_directories(root / "data" / "system");
  const auto log_path = root / "data" / "system" / "voice_intents.log";
  const auto sock = (root / "run" / "plna-ipc" / "voiced.sock").string();
  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "voiced: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "voiced: listening on " << sock
            << " (wake-word armed, no raw PCM to apps)" << std::endl;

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
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                          req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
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

}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "voiced serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "voiced serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "voiced: " << ex.what() << "\n";
    return 1;
  }
}
