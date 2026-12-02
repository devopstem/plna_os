#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace plna::voice {

struct EngineResult {
  bool ok = false;
  std::string text;
  std::string error;
  std::vector<float> pcm;
  int sample_rate = 0;
};

// True when this binary was linked with whisper / llama / piper.
bool VoiceEnginesLinked();

EngineResult TranscribePcm(const std::string& model_path, const float* pcm,
                           int n_samples);

EngineResult CompleteIntentLlm(const std::string& model_path,
                               std::string_view transcript);

EngineResult SynthesizeSpeech(const std::string& onnx_path,
                              const std::string& json_path,
                              std::string_view text);

}  // namespace plna::voice
