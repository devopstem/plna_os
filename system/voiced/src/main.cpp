#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <cstdint>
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
#include "plna/voice/engines.hpp"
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
bool WriteWav(const fs::path& path, const std::vector<float>& pcm, int rate) {
  if (pcm.empty() || rate <= 0) return false;
  std::vector<std::int16_t> samples(pcm.size());
  for (size_t i = 0; i < pcm.size(); ++i) {
    float x = pcm[i];
    if (x > 1.f) x = 1.f;
    if (x < -1.f) x = -1.f;
    samples[i] = static_cast<std::int16_t>(x * 32767.f);
  }
  const std::uint32_t data_bytes =
      static_cast<std::uint32_t>(samples.size() * sizeof(std::int16_t));
  const std::uint32_t riff = 36 + data_bytes;
  std::ofstream out(path, std::ios::binary);
  if (!out) return false;
  auto w32 = [&](std::uint32_t v) {
    char b[4] = {static_cast<char>(v), static_cast<char>(v >> 8),
                 static_cast<char>(v >> 16), static_cast<char>(v >> 24)};
    out.write(b, 4);
  };
  auto w16 = [&](std::uint16_t v) {
    char b[2] = {static_cast<char>(v), static_cast<char>(v >> 8)};
    out.write(b, 2);
  };
  out.write("RIFF", 4);
  w32(riff);
  out.write("WAVEfmt ", 8);
  w32(16);
  w16(1);
  w16(1);
  w32(static_cast<std::uint32_t>(rate));
  w32(static_cast<std::uint32_t>(rate * 2));
  w16(2);
  w16(16);
  out.write("data", 4);
  w32(data_bytes);
  out.write(reinterpret_cast<const char*>(samples.data()),
            static_cast<std::streamsize>(data_bytes));
  return static_cast<bool>(out);
}

bool PathInside(const fs::path& root, const fs::path& file) {
  std::error_code ec;
  const auto base = fs::weakly_canonical(root, ec);
  if (ec) return false;
  const auto full = fs::weakly_canonical(file, ec);
  if (ec) return false;
  const auto b = base.string();
  const auto f = full.string();
  return f == b || (f.size() > b.size() && f[b.size()] == '/' &&
                    f.compare(0, b.size(), b) == 0);
}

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
          {"engines_linked", plna::voice::VoiceEnginesLinked()},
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
      if (transcript.empty() && req.body.contains("pcm_path")) {
        const fs::path pcm_path = req.body.value("pcm_path", std::string());
        if (!plna::voice::VoiceEnginesLinked() || !presence.asr) {
          resp.ok = false;
          resp.error =
              "STT engine not linked (build with PLNA_WITH_VOICE_ENGINES)";
          return resp;
        }
        if (!PathInside(root, pcm_path)) {
          resp.ok = false;
          resp.error = "DENIED: pcm_path outside sysroot";
          return resp;
        }
        std::ifstream in(pcm_path, std::ios::binary);
        in.seekg(0, std::ios::end);
        const auto sz = in.tellg();
        in.seekg(0);
        if (sz <= 0 || (static_cast<size_t>(sz) % sizeof(float)) != 0) {
          resp.ok = false;
          resp.error = "pcm_path is not float32 PCM";
          return resp;
        }
        std::vector<float> pcm(static_cast<size_t>(sz) / sizeof(float));
        in.read(reinterpret_cast<char*>(pcm.data()), sz);
        const auto heard =
            plna::voice::TranscribePcm(paths.asr_model, pcm.data(),
                                      static_cast<int>(pcm.size()));
        if (!heard.ok) {
          resp.ok = false;
          resp.error = heard.error.empty() ? "whisper failed" : heard.error;
          return resp;
        }
        transcript = heard.text;
      } else if (transcript.empty() && req.body.contains("pcm_b64")) {
        resp.ok = false;
        resp.error = "pass pcm_path (float32 16 kHz) instead of pcm_b64";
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
      std::string engine = presence.tts ? "piper-pending-link" : "stub";
      std::string note = "Piper PCM synthesis deferred to PLNA_WITH_VOICE_ENGINES";
      int samples = 0;
      std::string wav;
      if (plna::voice::VoiceEnginesLinked() && presence.tts) {
        const auto syn = plna::voice::SynthesizeSpeech(
            paths.tts_onnx, paths.tts_json, text);
        if (syn.ok) {
          const auto wav_path = root / "data" / "system" / "last_tts.wav";
          if (WriteWav(wav_path, syn.pcm, syn.sample_rate)) {
            engine = "piper";
            note = "wav written for audiod";
            samples = static_cast<int>(syn.pcm.size());
            wav = wav_path.string();
          } else {
            note = "piper pcm ok but wav write failed";
          }
        } else {
          note = syn.error.empty() ? "piper failed" : syn.error;
        }
      }
      resp.ok = true;
      resp.body = {
          {"accepted", true},
          {"tts_ready", presence.tts},
          {"engine", engine},
          {"audiod_queued", audiod_ok},
          {"samples", samples},
          {"wav", wav},
          {"note", note},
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
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "voiced: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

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
        resp = Handle(req, root, log_path);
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
