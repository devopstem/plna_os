#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace plna::catalog {

struct IntentInfo {
  std::string_view id;
  std::string_view command;  // empty => UI-only / no actuator
  bool actuator = false;
};

const std::vector<IntentInfo>& BuiltinIntents();

bool IntentKnown(std::string_view intent_id);

// Deny-rail: known + no forbidden substrings (apt/shell/root/exec/bash).
bool IntentAllowed(std::string_view intent_id);

std::optional<IntentInfo> FindIntent(std::string_view intent_id);

// Mapped plna.cmd.* or nullopt if UI-only / unknown.
std::optional<std::string> IntentToCommand(std::string_view intent_id);

// Pipe-separated list for LLM prompts / GBNF (quoted ids).
std::string IntentGrammarAlternation();

}  // namespace plna::catalog
