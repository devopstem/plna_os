#include "plna/voice/engines.hpp"

#include <mutex>
#include <string>

#include "whisper.h"

namespace plna::voice {
namespace {

std::mutex g_mu;
whisper_context* g_ctx = nullptr;
std::string g_path;

whisper_context* Context(const std::string& path, std::string& err) {
  if (g_ctx && g_path == path) return g_ctx;
  if (g_ctx) {
    whisper_free(g_ctx);
    g_ctx = nullptr;
  }
  auto params = whisper_context_default_params();
  params.use_gpu = false;
  g_ctx = whisper_init_from_file_with_params(path.c_str(), params);
  if (!g_ctx) {
    err = "whisper_init failed";
    return nullptr;
  }
  g_path = path;
  return g_ctx;
}

}  // namespace

EngineResult TranscribePcm(const std::string& model_path, const float* pcm,
                           int n_samples) {
  EngineResult out;
  if (model_path.empty() || pcm == nullptr || n_samples <= 0) {
    out.error = "pcm required";
    return out;
  }
  std::lock_guard lock(g_mu);
  auto* ctx = Context(model_path, out.error);
  if (!ctx) return out;

  auto wparams = whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
  wparams.n_threads = 4;
  wparams.language = "ru";
  wparams.detect_language = false;
  wparams.translate = false;
  wparams.print_progress = false;
  wparams.print_realtime = false;
  wparams.print_timestamps = false;
  wparams.print_special = false;
  wparams.no_timestamps = true;
  wparams.single_segment = false;

  if (whisper_full(ctx, wparams, pcm, n_samples) != 0) {
    out.error = "whisper_full failed";
    return out;
  }
  const int n = whisper_full_n_segments(ctx);
  std::string text;
  for (int i = 0; i < n; ++i) {
    const char* seg = whisper_full_get_segment_text(ctx, i);
    if (!seg) continue;
    if (!text.empty()) text.push_back(' ');
    text += seg;
  }
  while (!text.empty() && (text.front() == ' ' || text.front() == '\n')) {
    text.erase(text.begin());
  }
  out.ok = true;
  out.text = std::move(text);
  return out;
}

}  // namespace plna::voice
