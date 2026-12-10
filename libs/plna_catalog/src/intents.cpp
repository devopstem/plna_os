#include "plna/catalog/intents.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace plna::catalog {
namespace {

// Keep in sync with schemas/intents.catalog.json — CI cross-checks.
constexpr IntentInfo kIntents[] = {
    {"plna.intent.unknown", "", false},
    {"plna.intent.system.help", "", false},
    {"plna.intent.system.battery", "plna.cmd.system.power.get", true},
    {"plna.intent.system.network", "plna.cmd.system.network.get", true},
    {"plna.intent.venue.light.set", "plna.cmd.iot.light.set", true},
    {"plna.intent.venue.door.unlock", "plna.cmd.iot.door.unlock", true},
    {"plna.intent.venue.door.lock", "plna.cmd.iot.door.lock", true},
    {"plna.intent.venue.hvac.set", "plna.cmd.iot.hvac.set", true},
    {"plna.intent.venue.scene.apply", "plna.cmd.iot.scene.apply", true},
    {"plna.intent.club.light.set", "plna.cmd.iot.light.set", true},
    {"plna.intent.club.door.unlock", "plna.cmd.iot.door.unlock", true},
    {"plna.intent.planogram.open", "", false},
    {"plna.intent.account.balance", "", false},
    {"plna.intent.session.pc.status", "plna.cmd.session.pc.get", true},
    {"plna.intent.retail.scan", "plna.cmd.media.scan.barcode", true},
};

constexpr const char* kDeny[] = {"apt", "shell", "root", "exec", "bash"};

std::string Lower(std::string_view in) {
  std::string s(in);
  for (char& c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

bool HasDenyToken(std::string_view intent_id) {
  const auto low = Lower(intent_id);
  for (const char* bad : kDeny) {
    if (low.find(bad) != std::string::npos)
      return true;
  }
  return false;
}

}  // namespace

const std::vector<IntentInfo>& BuiltinIntents() {
  static const std::vector<IntentInfo> kVec(std::begin(kIntents), std::end(kIntents));
  return kVec;
}

bool IntentKnown(std::string_view intent_id) {
  return FindIntent(intent_id).has_value();
}

std::optional<IntentInfo> FindIntent(std::string_view intent_id) {
  for (const auto& i : kIntents) {
    if (i.id == intent_id)
      return i;
  }
  return std::nullopt;
}

bool IntentAllowed(std::string_view intent_id) {
  if (intent_id.rfind("plna.intent.", 0) != 0)
    return false;
  if (HasDenyToken(intent_id))
    return false;
  return IntentKnown(intent_id);
}

std::optional<std::string> IntentToCommand(std::string_view intent_id) {
  const auto info = FindIntent(intent_id);
  if (!info || !info->actuator || info->command.empty())
    return std::nullopt;
  return std::string(info->command);
}

std::string IntentGrammarAlternation() {
  std::ostringstream oss;
  bool first = true;
  for (const auto& i : kIntents) {
    if (!first)
      oss << " | ";
    first = false;
    oss << "\"" << i.id << "\"";
  }
  return oss.str();
}

}  // namespace plna::catalog
