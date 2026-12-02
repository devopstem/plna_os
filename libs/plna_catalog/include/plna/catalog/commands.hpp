#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>
 
namespace plna::catalog {

struct CommandInfo {
  std::string_view id;
  std::string_view broker;      // iotd | gpiod | …
  std::string_view permission;  // plna.permission.*
};

// Compiled allow-list mirroring schemas/commands.catalog.json (CI cross-checks).
const std::vector<CommandInfo>& BuiltinCommands();

bool CommandKnown(std::string_view command_id);

std::optional<CommandInfo> FindCommand(std::string_view command_id);

// Map short IPC method on a broker to a catalog command id.
// Accepts full "plna.cmd.…" or broker-local "light.set" / "gpio.write".
std::optional<std::string> ResolveCommandId(std::string_view broker,
                                             std::string_view method,
                                             std::string_view body_command);

// True if command_id is registered for this broker name (e.g. "iotd").
bool CommandBelongsToBroker(std::string_view command_id,
                            std::string_view broker);

}
