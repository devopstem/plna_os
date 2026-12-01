#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"
#include "plna/voice/offline_pipeline.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

// Orchestrator (ADR-010): wake + STT + aid LLM + TTS request.
// Apps never receive PCM. Real whisper/piper link is PLNA_WITH_VOICE_ENGINES.
struct VoiceState {
  std::mutex mu;
  bool wake_armed = true;
  bool listening = false;
  std::string last_transcript;
  std::string last_intent;
  std::string last_reply;
  std::deque<nlohmann::json> history;
};

VoiceState g_voice;

void PushHistory(nlohmann::json entry) {
  g_voice.history.push_front(std::move(entry));
  while (g_voice.history.size() > 32) g_voice.history.pop_back();
}

// Broker→broker hop: voiced asks aid for allowlisted intent JSON.
nlohmann::json CompleteViaAid(const fs::path& root, std::string_view package,
                              std::string_view transcript) {
  const auto sock = (root / "run" / "plna-ipc" / "aid.sock").string();
  const int fd = plna::ipc::ConnectUnix(sock);
  if (fd < 0) return {};
  plna::ipc::BackendRequest be;
  be.id = "voiced-aid-1";
  be.package = std::string(package);
  be.method = "complete_intent";
  be.body = {{"transcript", std::string(transcript)}};
  be.gateway = plna::ipc::MintBackendGateway(be.id, be.package, be.method,
                                            plna::ipc::DefaultIpcSecret());
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(be))) {
    plna::ipc::CloseFd(fd);
    return {};
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return {};
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) return {};
  return resp.body;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& root, const fs::path& log_path) {
  plna::ipc::Response resp;
  resp.id = req.id;
  const auto paths = plna::voice::ResolveModelPaths(root.string());
  const auto presence = plna::voice::ProbeModels(paths);
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_voice.mu);
      resp.ok = true;
      resp.body = {
          {"service", "voiced"},
          {"version", 2},
          {"mode", "offline-pipeline-scaffold"},
          {"wake_word_armed", g_voice.wake_armed},
          {"listening", g_voice.listening},
          {"daemon", "PLNA Daemon"},
          {"raw_pcm_to_apps", false},
          {"models", {{"asr", presence.asr},
                      {"llm", presence.llm},
                      {"tts", presence.tts},
                      {"detail", presence.detail}}},
          {"methods",
           {"status", "listen_start", "listen_stop", "push_intent",
            "last_intent", "utterance", "speak"}},
      };
    } else if (req.method == "listen_start") {
      std::lock_guard lock(g_voice.mu);
      g_voice.listening = true;
      resp.ok = true;
      resp.body = {{"listening", true},
                   {"source", "system-orb"},
                   {"asr_ready", presence.asr}};
    } else if (req.method == "listen_stop") {
      std::lock_guard lock(g_voice.mu);
      g_voice.listening = false;
      resp.ok = true;
      resp.body = {{"listening", false}};
    } else if (req.method == "push_intent") {
      const std::string transcript =
          req.body.value("transcript", std::string());
      const std::string intent =
          req.body.value("intent", "plna.intent.unknown");
      if (!plna::voice::IntentAllowed(intent) &&
          intent != "plna.intent.unknown") {
        resp.ok = false;
        resp.error = "DENIED: intent not allowlisted";
        return resp;
      }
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
    } else if (req.method == "utterance") {
      // Full offline path: transcript → aid (LLM/rules) → allowlisted intent.
      // When ASR weights exist, future code runs whisper on audiod PCM here.
      std::string transcript = req.body.value("transcript", std::string());
      if (transcript.empty() && req.body.contains("pcm_b64")) {
        resp.ok = false;
        resp.error =
            "STT engine not linked (place ggml-base.bin and enable "
            "PLNA_WITH_VOICE_ENGINES)";
        return resp;
      }
      if (transcript.empty()) {
        resp.ok = false;
        resp.error = "transcript or pcm required";
        return resp;
      }
      nlohmann::json out = CompleteViaAid(root, req.package, transcript);
      std::string via = "aid";
      if (out.empty()) {
        out = plna::voice::InferIntentRules(transcript);
        via = "rules-local-fallback";
      }
      if (!plna::voice::IntentAllowed(out.value("intent", ""))) {
        resp.ok = false;
        resp.error = "DENIED: intent not allowlisted";
        return resp;
      }
      out["via"] = via;
      out["asr_weights"] = presence.asr;
      out["llm_weights"] = presence.llm;
      out["tts_weights"] = presence.tts;
      {
        std::lock_guard lock(g_voice.mu);
        g_voice.last_transcript = transcript;
        g_voice.last_intent = out.value("intent", "");
        g_voice.last_reply = out.value("reply", "");
        g_voice.listening = false;
        PushHistory(out);
      }
      {
        std::ofstream log(log_path, std::ios::app);
        log << req.package << " | " << out.value("intent", "") << " | "
            << transcript << "\n";
      }
      std::cout << "voiced: utterance → " << out.value("intent", "") << " — "
                << transcript << " (" << via << ")" << std::endl;
      resp.ok = true;
      resp.body = std::move(out);
    } else if (req.method == "speak") {
      // TTS: Piper when linked; scaffold queues text and hints audiod.
      const std::string text = req.body.value("text", std::string());
      if (text.empty()) {
        resp.ok = false;
        resp.error = "text required";
        return resp;
      }
      {
        std::lock_guard lock(g_voice.mu);
        g_voice.last_reply = text;
      }
      // Best-effort hop to audiod play_pcm stub (no raw PCM bytes yet).
      bool audiod_ok = false;
      {
        const auto sock = (root / "run" / "plna-ipc" / "audiod.sock").string();
        const int fd = plna::ipc::ConnectUnix(sock);
        if (fd >= 0) {
          plna::ipc::BackendRequest be;
          be.id = "voiced-audiod-1";
          be.package = req.package;
          be.method = "play_pcm";
          be.body = {{"bytes", 0}, {"text", text}, {"sample_rate", 22050}};
          be.gateway = plna::ipc::MintBackendGateway(
              be.id, be.package, be.method, plna::ipc::DefaultIpcSecret());
          if (plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(be))) {
            std::string raw;
            if (plna::ipc::ReadFrame(fd, raw)) {
              audiod_ok = plna::ipc::ParseResponse(raw).ok;
            }
          }
          plna::ipc::CloseFd(fd);
        }
      }
      resp.ok = true;
      resp.body = {
          {"accepted", true},
          {"tts_ready", presence.tts},
          {"engine", presence.tts ? "piper-pending-link" : "stub"},
          {"audiod_queued", audiod_ok},
          {"note", "Piper PCM synthesis deferred to PLNA_WITH_VOICE_ENGINES"},
          {"text", text},
      };
      std::cout << "voiced: speak [" << req.package << "] " << text << "\n";
    } else if (req.method == "last_intent") {
      std::lock_guard lock(g_voice.mu);
      resp.ok = true;
      resp.body = {
          {"intent", g_voice.last_intent},
          {"transcript", g_voice.last_transcript},
          {"reply", g_voice.last_reply},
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
  fs::create_directories(root / "plna" / "voice" / "asr");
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
            << " (offline pipeline scaffold, no raw PCM to apps)" << std::endl;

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
        resp = Handle(req, root, log_path);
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
