#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/intents.hpp"
#include "plna/voice/engines.hpp"

#include "llama.h"

namespace plna::voice {
namespace {

std::mutex g_mu;
llama_model* g_model = nullptr;
llama_context* g_ctx = nullptr;
const llama_vocab* g_vocab = nullptr;
std::string g_path;
bool g_backend = false;

bool Ensure(const std::string& path, std::string& err) {
  if (!g_backend) {
    llama_backend_init();
    g_backend = true;
  }
  if (g_model && g_path == path && g_ctx)
    return true;
  if (g_ctx) {
    llama_free(g_ctx);
    g_ctx = nullptr;
  }
  if (g_model) {
    llama_model_free(g_model);
    g_model = nullptr;
  }
  auto mp = llama_model_default_params();
  g_model = llama_model_load_from_file(path.c_str(), mp);
  if (!g_model) {
    err = "llama_model_load failed";
    return false;
  }
  g_vocab = llama_model_get_vocab(g_model);
  auto cp = llama_context_default_params();
  cp.n_ctx = 1024;
  cp.n_batch = 512;
  cp.n_ubatch = 512;
  cp.n_threads = 4;
  cp.n_threads_batch = 4;
  g_ctx = llama_init_from_model(g_model, cp);
  if (!g_ctx) {
    err = "llama_init_from_model failed";
    return false;
  }
  g_path = path;
  return true;
}

std::string Prompt(std::string_view transcript) {
  std::string allowed;
  for (const auto& i : plna::catalog::BuiltinIntents()) {
    if (!allowed.empty())
      allowed += ", ";
    allowed += i.id;
  }
  return std::string(
             "You are PLNA Daemon, an offline kiosk assistant. "
             "Reply with one JSON object and nothing else. "
             "Keys: intent, slots, reply. "
             "intent must be exactly one of: ") +
         allowed +
         ". Never emit shell, apt, root, or exec. "
         "User said: " +
         std::string(transcript) + "\nJSON:";
}

}  // namespace

EngineResult CompleteIntentLlm(const std::string& model_path, std::string_view transcript) {
  EngineResult out;
  if (model_path.empty() || transcript.empty()) {
    out.error = "model and transcript required";
    return out;
  }
  std::lock_guard lock(g_mu);
  if (!Ensure(model_path, out.error))
    return out;

  const std::string prompt = Prompt(transcript);
  std::vector<llama_token> tokens(512);
  const int n = llama_tokenize(g_vocab,
                               prompt.c_str(),
                               static_cast<int32_t>(prompt.size()),
                               tokens.data(),
                               static_cast<int32_t>(tokens.size()),
                               true,
                               true);
  if (n <= 0 || n > 480) {
    out.error = "tokenize failed";
    return out;
  }
  tokens.resize(static_cast<size_t>(n));

  llama_memory_clear(llama_get_memory(g_ctx), true);

  llama_batch_ext* batch = llama_batch_ext_init(g_ctx);
  for (int i = 0; i < n; ++i) {
    const int32_t idx = llama_batch_ext_add_token(batch, 0, tokens[static_cast<size_t>(i)]);
    if (idx < 0) {
      llama_batch_ext_free(batch);
      out.error = "batch add failed";
      return out;
    }
    llama_pos pos = i;
    llama_batch_ext_set_pos(batch, idx, &pos);
    llama_batch_ext_set_output_logits(batch, idx, i == n - 1);
  }
  if (llama_process(g_ctx, LLAMA_PROCESS_TYPE_DECODE, batch) != 0) {
    llama_batch_ext_free(batch);
    out.error = "llama_process prompt failed";
    return out;
  }

  const std::string grammar =
      std::string(
          "root ::= \"{\" ws \"\\\"intent\\\"\" ws \":\" ws intent ws \",\" "
          "ws \"\\\"slots\\\"\" ws \":\" ws slots ws \",\" ws \"\\\"reply\\\"\" "
          "ws \":\" ws string ws \"}\"\n"
          "intent ::= ") +
      plna::catalog::IntentGrammarAlternation() +
      "\n"
      "slots ::= \"{\" ws \"}\" | \"{\" ws \"\\\"on\\\"\" ws \":\" ws boolean "
      "ws \"}\" | \"{\" ws \"\\\"aisle\\\"\" ws \":\" ws number ws \"}\" | "
      "\"{\" ws \"\\\"action\\\"\" ws \":\" ws string ws \"}\" | \"{\" ws "
      "\"\\\"celsius\\\"\" ws \":\" ws number ws \"}\"\n"
      "boolean ::= \"true\" | \"false\"\n"
      "number ::= [0-9]+\n"
      "string ::= \"\\\"\" chars \"\\\"\"\n"
      "chars ::= char*\n"
      "char ::= [^\"\\\\] | \"\\\\\" [\"\\\\/bfnrt]\n"
      "ws ::= [ \\t\\n]*\n";

  auto sparams = llama_sampler_chain_default_params();
  llama_sampler* smpl = llama_sampler_chain_init(sparams);
  llama_sampler* gram = llama_sampler_init_grammar(g_vocab, grammar.c_str(), "root");
  if (!gram) {
    llama_sampler_free(smpl);
    llama_batch_ext_free(batch);
    out.error = "grammar init failed (fail closed)";
    return out;
  }
  llama_sampler_chain_add(smpl, gram);
  llama_sampler_chain_add(smpl, llama_sampler_init_greedy());

  std::string piece;
  int pos_n = n;
  int depth = 0;
  bool started = false;
  for (int step = 0; step < 128; ++step) {
    const llama_token id = llama_sampler_sample(smpl, g_ctx, -1);
    if (llama_vocab_is_eog(g_vocab, id))
      break;
    char buf[64];
    const int np = llama_token_to_piece(g_vocab, id, buf, sizeof(buf), 0, true);
    if (np > 0) {
      piece.append(buf, buf + np);
      for (int k = 0; k < np; ++k) {
        if (buf[k] == '{') {
          started = true;
          ++depth;
        } else if (buf[k] == '}') {
          --depth;
        }
      }
    }
    llama_batch_ext_clear(batch);
    const int32_t idx = llama_batch_ext_add_token(batch, 0, id);
    llama_pos pos = pos_n++;
    llama_batch_ext_set_pos(batch, idx, &pos);
    llama_batch_ext_set_output_logits(batch, idx, true);
    if (llama_process(g_ctx, LLAMA_PROCESS_TYPE_DECODE, batch) != 0)
      break;
    if (started && depth <= 0)
      break;
  }
  llama_sampler_free(smpl);
  llama_batch_ext_free(batch);

  const auto b = piece.find('{');
  if (b == std::string::npos) {
    out.error = "llm did not emit JSON";
    out.text = piece;
    return out;
  }
  std::string json = piece.substr(b);
  for (int i = 0; i < 4; ++i) {
    try {
      (void)nlohmann::json::parse(json);
      out.ok = true;
      out.text = json;
      return out;
    } catch (const std::exception&) {
      json.push_back('}');
    }
  }
  out.error = "llm JSON incomplete";
  out.text = piece;
  return out;
}

}  // namespace plna::voice
