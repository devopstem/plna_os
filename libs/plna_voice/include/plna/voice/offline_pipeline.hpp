#pragma once

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace plna::voice {

struct ModelPaths {
  std::string root;          // sysroot
  std::string asr_model;     // .../plna/voice/asr/ggml-base.bin
  std::string llm_model;     // .../plna/voice/llm/*.gguf (first found)
  std::string tts_onnx;      // .../plna/voice/tts/voices/*.onnx
  std::string tts_json;      // matching .onnx.json
  std::string policy;        // .../plna/voice/POLICY.json
};

ModelPaths ResolveModelPaths(std::string_view sysroot);

struct ModelPresence {
  bool asr = false;
  bool llm = false;
  bool tts = false;
  std::string detail;
};

ModelPresence ProbeModels(const ModelPaths& paths);

// Rule-based offline NLU used when LLM weights are absent (and as deny-rail
// after LLM): only plna.intent.* prefixes from POLICY / built-in map.
nlohmann::json InferIntentRules(std::string_view transcript);

// Returns true if intent id is allowlisted (plna.intent. system/club/retail…).
bool IntentAllowed(std::string_view intent_id);

}
