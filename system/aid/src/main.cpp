#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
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

// Local LLM worker (ADR-010). Scaffold: rule NLU when GGUF absent.
// When PLNA_WITH_VOICE_ENGINES lands, llama.cpp loads /plna/voice/llm/*.gguf
// and must still emit allowlisted plna.intent.* JSON only — never shell/apt.
plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                           const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  const auto paths = plna::voice::ResolveModelPaths(root.string());
  const auto presence = plna::voice::ProbeModels(paths);
  try {
    if (req.method == "status") {
      resp.ok = true;
      resp.body = {
          {"service", "aid"},
          {"version", 1},
          {"role", "offline-llm-intent"},
          {"engine", presence.llm ? "gguf-pending-link" : "rules-fallback"},
          {"models", {{"asr", presence.asr},
                      {"llm", presence.llm},
                      {"tts", presence.tts},
                      {"detail", presence.detail}}},
          {"llm_path", paths.llm_model},
          {"raw_shell", false},
          {"methods", {"status", "complete_intent"}},
      };
    } else if (req.method == "complete_intent") {
      const std::string transcript =
          req.body.value("transcript", std::string());
      if (transcript.empty()) {
        resp.ok = false;
        resp.error = "transcript required";
        return resp;
      }
      // TODO(PLNA_WITH_VOICE_ENGINES): llama.cpp GGUF → JSON schema.
      // Always rail through IntentAllowed after model output.
      auto out = plna::voice::InferIntentRules(transcript);
      out["llm_weights"] = presence.llm;
      if (presence.llm) {
        out["note"] =
            "GGUF present but engine not linked; used rules-fallback";
      }
      if (!plna::voice::IntentAllowed(out.value("intent", ""))) {
        resp.ok = false;
        resp.error = "DENIED: intent not allowlisted";
        return resp;
      }
      resp.ok = true;
      resp.body = std::move(out);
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
  fs::create_directories(root / "plna" / "voice" / "llm");
  const auto sock = (root / "run" / "plna-ipc" / "aid.sock").string();
  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "aid: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  const auto paths = plna::voice::ResolveModelPaths(root.string());
  const auto presence = plna::voice::ProbeModels(paths);
  std::cout << "aid: listening on " << sock << " (" << presence.detail << ")"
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
    std::cerr << "aid serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "aid serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "aid: " << ex.what() << "\n";
    return 1;
  }
}
