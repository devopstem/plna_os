#include <cstdint>
#include <espeak-ng/speak_lib.h>
#include <fstream>
#include <mutex>
#include <onnxruntime/onnxruntime_c_api.h>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/voice/engines.hpp"

namespace plna::voice {
namespace {

std::mutex g_mu;
const OrtApi* g_api = nullptr;
OrtEnv* g_env = nullptr;
OrtSession* g_session = nullptr;
std::string g_onnx;
std::unordered_map<std::string, int64_t> g_ids;
float g_noise = 0.667f;
float g_length = 1.f;
float g_noise_w = 0.8f;
int g_rate = 22050;
bool g_espeak = false;

void OrtDrop(OrtStatus* st) {
  if (st && g_api)
    g_api->ReleaseStatus(st);
}

bool OrtOk(OrtStatus* st, std::string& err, const char* what) {
  if (!st)
    return true;
  err = std::string(what) + ": " + (g_api ? g_api->GetErrorMessage(st) : "ort");
  g_api->ReleaseStatus(st);
  return false;
}

std::string NextCp(std::string_view s, size_t& i) {
  if (i >= s.size())
    return {};
  const auto c = static_cast<unsigned char>(s[i]);
  size_t n = 1;
  if ((c & 0xE0) == 0xC0)
    n = 2;
  else if ((c & 0xF0) == 0xE0)
    n = 3;
  else if ((c & 0xF8) == 0xF0)
    n = 4;
  if (i + n > s.size())
    n = 1;
  std::string cp(s.substr(i, n));
  i += n;
  return cp;
}

bool LoadVoice(const std::string& onnx, const std::string& json_path, std::string& err) {
  if (!g_api) {
    const OrtApiBase* base = OrtGetApiBase();
    g_api = base ? base->GetApi(ORT_API_VERSION) : nullptr;
    if (!g_api) {
      err = "OrtGetApi failed";
      return false;
    }
  }
  if (!g_env) {
    if (!OrtOk(g_api->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "plna-tts", &g_env), err, "CreateEnv")) {
      return false;
    }
  }
  if (g_session && g_onnx == onnx)
    return true;
  if (g_session) {
    g_api->ReleaseSession(g_session);
    g_session = nullptr;
  }
  OrtSessionOptions* opt = nullptr;
  if (!OrtOk(g_api->CreateSessionOptions(&opt), err, "SessionOptions"))
    return false;
  OrtDrop(g_api->SetIntraOpNumThreads(opt, 2));
  OrtDrop(g_api->SetSessionGraphOptimizationLevel(opt, ORT_ENABLE_BASIC));
  if (!OrtOk(g_api->CreateSession(g_env, onnx.c_str(), opt, &g_session), err, "CreateSession")) {
    g_api->ReleaseSessionOptions(opt);
    return false;
  }
  g_api->ReleaseSessionOptions(opt);

  std::ifstream in(json_path);
  if (!in) {
    err = "missing piper json";
    return false;
  }
  nlohmann::json j;
  in >> j;
  g_ids.clear();
  for (auto it = j["phoneme_id_map"].begin(); it != j["phoneme_id_map"].end(); ++it) {
    if (it.value().is_array() && !it.value().empty()) {
      g_ids[it.key()] = it.value()[0].get<int64_t>();
    }
  }
  g_noise = j["inference"].value("noise_scale", 0.667f);
  g_length = j["inference"].value("length_scale", 1.f);
  g_noise_w = j["inference"].value("noise_w", 0.8f);
  g_rate = j["audio"].value("sample_rate", 22050);
  g_onnx = onnx;
  return true;
}

bool Espeak() {
  if (g_espeak)
    return true;
  if (espeak_Initialize(AUDIO_OUTPUT_RETRIEVAL, 0, "/usr/lib/x86_64-linux-gnu/espeak-ng-data", 0) <
      0) {
    return false;
  }
  g_espeak = true;
  return true;
}

std::vector<int64_t> PhonemeIds(std::string_view text) {
  std::vector<int64_t> ids;
  const auto pad = g_ids["_"];
  const auto bos = g_ids["^"];
  const auto eos = g_ids["$"];
  auto push_ph = [&](const std::string& ph) {
    ids.push_back(pad);
    const auto it = g_ids.find(ph);
    if (it != g_ids.end())
      ids.push_back(it->second);
  };
  ids.push_back(bos);
  std::string owned(text);
  const void* cursor = owned.c_str();
  espeak_SetVoiceByName("ru");
  while (cursor && *static_cast<const char*>(cursor)) {
    const char* ph = espeak_TextToPhonemes(&cursor, espeakCHARS_AUTO, espeakPHONEMES_IPA);
    if (!ph)
      break;
    std::string_view view(ph);
    size_t i = 0;
    while (i < view.size())
      push_ph(NextCp(view, i));
  }
  ids.push_back(eos);
  ids.push_back(pad);
  return ids;
}

}  // namespace

EngineResult SynthesizeSpeech(const std::string& onnx_path,
                              const std::string& json_path,
                              std::string_view text) {
  EngineResult out;
  if (onnx_path.empty() || text.empty()) {
    out.error = "onnx and text required";
    return out;
  }
  std::lock_guard lock(g_mu);
  if (!LoadVoice(onnx_path, json_path, out.error))
    return out;
  if (!Espeak()) {
    out.error = "espeak_Initialize failed";
    return out;
  }
  auto ids = PhonemeIds(text);
  if (ids.size() < 3) {
    out.error = "no phonemes";
    return out;
  }
  const int64_t n = static_cast<int64_t>(ids.size());
  int64_t dims_in[2] = {1, n};
  int64_t dims_len[1] = {1};
  int64_t dims_sc[1] = {3};
  int64_t len = n;
  float scales[3] = {g_noise, g_length, g_noise_w};

  OrtMemoryInfo* mem = nullptr;
  if (!OrtOk(g_api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &mem),
             out.error,
             "memory")) {
    return out;
  }
  OrtValue* in_ids = nullptr;
  OrtValue* in_len = nullptr;
  OrtValue* in_sc = nullptr;
  const bool ok_ids =
      OrtOk(g_api->CreateTensorWithDataAsOrtValue(mem,
                                                  ids.data(),
                                                  ids.size() * sizeof(int64_t),
                                                  dims_in,
                                                  2,
                                                  ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64,
                                                  &in_ids),
            out.error,
            "ids");
  const bool ok_len =
      OrtOk(g_api->CreateTensorWithDataAsOrtValue(
                mem, &len, sizeof(len), dims_len, 1, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_len),
            out.error,
            "len");
  const bool ok_sc = OrtOk(
      g_api->CreateTensorWithDataAsOrtValue(
          mem, scales, sizeof(scales), dims_sc, 1, ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, &in_sc),
      out.error,
      "scales");
  g_api->ReleaseMemoryInfo(mem);
  if (!ok_ids || !ok_len || !ok_sc) {
    if (in_ids)
      g_api->ReleaseValue(in_ids);
    if (in_len)
      g_api->ReleaseValue(in_len);
    if (in_sc)
      g_api->ReleaseValue(in_sc);
    return out;
  }

  const char* names_in[] = {"input", "input_lengths", "scales"};
  const OrtValue* inputs[] = {in_ids, in_len, in_sc};
  const char* names_out[] = {"output"};
  OrtValue* output = nullptr;
  const bool ran = OrtOk(
      g_api->Run(g_session, nullptr, names_in, inputs, 3, names_out, 1, &output), out.error, "Run");
  g_api->ReleaseValue(in_ids);
  g_api->ReleaseValue(in_len);
  g_api->ReleaseValue(in_sc);
  if (!ran || !output)
    return out;

  OrtTensorTypeAndShapeInfo* info = nullptr;
  if (!OrtOk(g_api->GetTensorTypeAndShape(output, &info), out.error, "shape")) {
    g_api->ReleaseValue(output);
    return out;
  }
  size_t count = 0;
  OrtDrop(g_api->GetTensorShapeElementCount(info, &count));
  g_api->ReleaseTensorTypeAndShapeInfo(info);
  float* data = nullptr;
  if (!OrtOk(g_api->GetTensorMutableData(output, reinterpret_cast<void**>(&data)),
             out.error,
             "data")) {
    g_api->ReleaseValue(output);
    return out;
  }
  out.pcm.assign(data, data + count);
  out.sample_rate = g_rate;
  out.ok = !out.pcm.empty();
  g_api->ReleaseValue(output);
  if (!out.ok)
    out.error = "empty audio";
  return out;
}

}  // namespace plna::voice
