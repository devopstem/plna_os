#include "plna/voice/offline_pipeline.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>

#include "plna/catalog/intents.hpp"

namespace fs = std::filesystem;

namespace plna::voice {
namespace {

std::string Lower(std::string_view in) {
  std::string s(in);
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool Contains(std::string_view hay, std::string_view needle) {
  return hay.find(needle) != std::string_view::npos;
}

std::string FirstFile(const fs::path& dir, std::string_view ext) {
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) return {};
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    if (ec) break;
    if (!e.is_regular_file(ec)) continue;
    if (e.path().extension() == ext) return e.path().string();
  }
  return {};
}

}

ModelPaths ResolveModelPaths(std::string_view sysroot) {
  ModelPaths p;
  p.root = std::string(sysroot);
  const fs::path voice = fs::path(p.root) / "plna" / "voice";
  p.asr_model = (voice / "asr" / "ggml-base.bin").string();
  p.llm_model = FirstFile(voice / "llm", ".gguf");
  p.tts_onnx = FirstFile(voice / "tts" / "voices", ".onnx");
  if (!p.tts_onnx.empty()) {
    const fs::path j = fs::path(p.tts_onnx).string() + ".json";
    if (fs::is_regular_file(j)) p.tts_json = j.string();
  }
  p.policy = (voice / "POLICY.json").string();
  return p;
}

ModelPresence ProbeModels(const ModelPaths& paths) {
  ModelPresence m;
  std::error_code ec;
  m.asr = fs::is_regular_file(paths.asr_model, ec) &&
          fs::file_size(paths.asr_model, ec) > 0;
  m.llm = !paths.llm_model.empty() && fs::is_regular_file(paths.llm_model, ec) &&
          fs::file_size(paths.llm_model, ec) > 0;
  m.tts = !paths.tts_onnx.empty() && fs::is_regular_file(paths.tts_onnx, ec) &&
          fs::file_size(paths.tts_onnx, ec) > 0;
  m.detail = std::string("asr=") + (m.asr ? "yes" : "no") +
             " llm=" + (m.llm ? "yes" : "no") +
             " tts=" + (m.tts ? "yes" : "no");
  return m;
}

bool IntentAllowed(std::string_view intent_id) {
  // ADR-012: catalog-only allow-list (fail closed). Prefix alone is not enough.
  return plna::catalog::IntentAllowed(intent_id);
}

nlohmann::json InferIntentRules(std::string_view transcript) {
  const std::string t = Lower(transcript);
  nlohmann::json out{
      {"engine", "rules"},
      {"transcript", std::string(transcript)},
      {"intent", "plna.intent.unknown"},
      {"slots", nlohmann::json::object()},
      {"reply", "Не понял команду."},
  };

  auto set = [&](const char* intent, const char* reply,
                 nlohmann::json slots = nlohmann::json::object()) {
    out["intent"] = intent;
    out["reply"] = reply;
    out["slots"] = std::move(slots);
    if (auto cmd = plna::catalog::IntentToCommand(intent)) {
      out["command"] = *cmd;
    } else {
      out.erase("command");
    }
  };

  if (Contains(t, "планограм") || Contains(t, "planogram") ||
      Contains(t, "алле") || Contains(t, "aisle")) {
    set("plna.intent.planogram.open", "Открываю планограмму.",
        {{"aisle", 1}});
  } else if (Contains(t, "кондиц") || Contains(t, "hvac") ||
             Contains(t, "климат")) {
    set("plna.intent.venue.hvac.set", "Настраиваю климат.",
        {{"celsius", 22}});
  } else if (Contains(t, "свет") || Contains(t, "light") ||
             Contains(t, "ламп")) {
    const bool on = Contains(t, "вкл") || Contains(t, "on") ||
                    Contains(t, "зажг");
    // Club alias kept for existing kiosk phrases; maps to same cmd.
    set("plna.intent.club.light.set",
        on ? "Включаю свет." : "Выключаю свет.",
        {{"on", on}});
  } else if (Contains(t, "батар") || Contains(t, "battery") ||
             Contains(t, "заряд")) {
    set("plna.intent.system.battery", "Смотрю заряд батареи.");
  } else if (Contains(t, "сети") || Contains(t, "wifi") ||
             Contains(t, "интернет") || Contains(t, "network")) {
    set("plna.intent.system.network", "Проверяю сеть.");
  } else if (Contains(t, "счёт") || Contains(t, "счет") ||
             Contains(t, "баланс") || Contains(t, "account")) {
    set("plna.intent.account.balance", "Запрашиваю счёт.");
  } else if (Contains(t, "дверь") || Contains(t, "door") ||
             Contains(t, "замок")) {
    if (Contains(t, "закр") || Contains(t, "lock")) {
      set("plna.intent.venue.door.lock", "Запираю дверь.",
          {{"action", "lock"}});
    } else {
      set("plna.intent.club.door.unlock", "Команда двери принята.",
          {{"action", "unlock"}});
    }
  } else if (Contains(t, "скан") || Contains(t, "barcode") ||
             Contains(t, "штрих")) {
    set("plna.intent.retail.scan", "Запускаю сканер.");
  } else if (Contains(t, "помог") || Contains(t, "help") ||
             Contains(t, "команд")) {
    set("plna.intent.system.help",
        "Могу: планограмма, свет, климат, батарея, сеть, счёт, дверь, сканер.");
  }

  if (!IntentAllowed(out["intent"].get<std::string>())) {
    set("plna.intent.unknown", "Команда запрещена политикой.");
  }
  return out;
}

}
