#include "plna/voice/engines.hpp"

namespace plna::voice {
namespace {

EngineResult Missing(const char* what) {
  EngineResult r;
  r.ok = false;
  r.error = std::string(what) +
            " engine not linked (cmake -DPLNA_WITH_VOICE_ENGINES=ON)";
  return r;
}

}  // namespace

EngineResult TranscribePcm(const std::string&, const float*, int) {
  return Missing("whisper");
}

EngineResult CompleteIntentLlm(const std::string&, std::string_view) {
  return Missing("llama");
}

EngineResult SynthesizeSpeech(const std::string&, const std::string&,
                              std::string_view) {
  return Missing("piper");
}

}  // namespace plna::voice
