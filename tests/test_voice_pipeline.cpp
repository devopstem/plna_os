#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

#include "plna/voice/offline_pipeline.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  auto j = plna::voice::InferIntentRules("открой планограмму аллея 1");
  assert(j["intent"] == "plna.intent.planogram.open");
  assert(plna::voice::IntentAllowed(j["intent"].get<std::string>()));

  j = plna::voice::InferIntentRules("включи свет в клубе");
  assert(j["intent"] == "plna.intent.club.light.set");
  assert(j["slots"]["on"] == true);

  j = plna::voice::InferIntentRules("покажи батарею");
  assert(j["intent"] == "plna.intent.system.battery");

  assert(!plna::voice::IntentAllowed("os.apt_update"));
  assert(!plna::voice::IntentAllowed("plna.intent.shell.root"));
  assert(!plna::voice::IntentAllowed("plna.intent.not.in.catalog"));

  j = plna::voice::InferIntentRules("включи кондиционер");
  assert(j["intent"] == "plna.intent.venue.hvac.set");
  assert(j.contains("command"));
  assert(j["command"] == "plna.cmd.iot.hvac.set");

  const fs::path missing_root =
      fs::current_path() / "plna-voice-missing-no-such";
  const auto missing =
      plna::voice::ResolveModelPaths(missing_root.string());
  const auto p0 = plna::voice::ProbeModels(missing);
  assert(!p0.asr && !p0.llm && !p0.tts);

  plna::test::PrivateTmpDir tmpdir("plna-voice-probe");
  const fs::path tmp = tmpdir.path;
  fs::create_directories(tmp / "plna" / "voice" / "asr");
  fs::create_directories(tmp / "plna" / "voice" / "llm");
  fs::create_directories(tmp / "plna" / "voice" / "tts" / "voices");
  {
    std::ofstream(tmp / "plna" / "voice" / "asr" / "ggml-base.bin") << "x";
    std::ofstream(tmp / "plna" / "voice" / "llm" / "toy.gguf") << "y";
    std::ofstream(tmp / "plna" / "voice" / "tts" / "voices" / "v.onnx") << "z";
    std::ofstream(tmp / "plna" / "voice" / "tts" / "voices" / "v.onnx.json")
        << "{}";
  }
  const auto paths = plna::voice::ResolveModelPaths(tmp.string());
  const auto p1 = plna::voice::ProbeModels(paths);
  assert(p1.asr && p1.llm && p1.tts);
  assert(!paths.tts_json.empty());

  std::cout << "test_voice_pipeline OK\n";
  return 0;
}
