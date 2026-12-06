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

struct AudioState {
  std::mutex mu;
  bool mic_held_by_voiced = true;
  bool capturing = false;
  bool playing = false;
  int volume_pct = 70;
};

AudioState g_audio;

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      std::lock_guard lock(g_audio.mu);
      auto snd = plna::hal::ListSoundDevices();
      resp.ok = true;
      resp.body = {
          {"service", "audiod"},
          {"version", 3},
          {"backend", snd.value("backend", "unknown")},
          {"hal", snd},
          {"mic_exclusive_voiced", g_audio.mic_held_by_voiced},
          {"capturing", g_audio.capturing},
          {"volume_pct", g_audio.volume_pct},
          {"raw_pcm_to_apps", false},
          {"methods",
           {"status", "play_tone", "set_volume", "capture_start",
            "capture_stop", "play_pcm"}},
      };
    } else if (req.method == "play_tone") {
      std::lock_guard lock(g_audio.mu);
      g_audio.playing = true;
      const auto freq = req.body.value("hz", 440);
      std::cout << "audiod: TONE " << freq << "Hz [" << req.package << "]\n";
      g_audio.playing = false;
      resp.ok = true;
      resp.body = {{"played", true}, {"hz", freq}, {"mode", "stub"}};
    } else if (req.method == "set_volume") {
      std::lock_guard lock(g_audio.mu);
      g_audio.volume_pct = req.body.value("pct", g_audio.volume_pct);
      if (g_audio.volume_pct < 0) g_audio.volume_pct = 0;
      if (g_audio.volume_pct > 100) g_audio.volume_pct = 100;
      resp.ok = true;
      resp.body = {{"volume_pct", g_audio.volume_pct}};
    } else if (req.method == "capture_start") {
      // Platform voice path only — PCM must stay inside audiod→voiced.
      std::lock_guard lock(g_audio.mu);
      if (!g_audio.mic_held_by_voiced) {
        resp.ok = false;
        resp.error = "DENIED: mic not held by voiced path";
        return resp;
      }
      g_audio.capturing = true;
      resp.ok = true;
      resp.body = {{"capturing", true},
                   {"mode", "stub"},
                   {"note", "PCM buffered for voiced STT only"}};
    } else if (req.method == "capture_stop") {
      std::lock_guard lock(g_audio.mu);
      g_audio.capturing = false;
      resp.ok = true;
      resp.body = {{"capturing", false},
                   {"pcm_frames", 0},
                   {"mode", "stub"}};
    } else if (req.method == "play_pcm") {
      std::lock_guard lock(g_audio.mu);
      g_audio.playing = true;
      const auto bytes = req.body.value("bytes", 0);
      std::cout << "audiod: PLAY_PCM bytes=" << bytes << " [" << req.package
                << "]\n";
      g_audio.playing = false;
      resp.ok = true;
      resp.body = {{"played", true}, {"bytes", bytes}, {"mode", "stub"}};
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
  const auto sock = (root / "run" / "plna-ipc" / "audiod.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "audiod: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "audiod: listening on " << sock
            << " (PipeWire stub; mic owned by voiced)\n";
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
    std::cerr << "audiod serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  return CmdServe(args);
}
