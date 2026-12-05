#include "plna/catalog/commands.hpp"

#include <unordered_map>

namespace plna::catalog {
namespace {

// Keep in sync with schemas/commands.catalog.json — CI cross-checks literals.
constexpr CommandInfo kCommands[] = {
    {"plna.cmd.iot.light.set", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.light.get", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.door.lock", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.door.unlock", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.hvac.set", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.relay.set", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.iot.scene.apply", "iotd", "plna.permission.IOT_CONTROL"},
    {"plna.cmd.gpio.write", "gpiod", "plna.permission.GPIO_CONTROL"},
    {"plna.cmd.session.pc.get", "datad", "plna.permission.SESSION_READ"},
    {"plna.cmd.session.pc.start", "datad", "plna.permission.SESSION_WRITE"},
    {"plna.cmd.session.pc.stop", "datad", "plna.permission.SESSION_WRITE"},
    {"plna.cmd.media.scan.barcode", "camerad", "plna.permission.CAMERA_SCAN"},
    {"plna.cmd.media.capture.still", "camerad", "plna.permission.CAMERA"},
    {"plna.cmd.peripheral.scale.read", "usbd", "plna.permission.USB_PERIPHERAL"},
    {"plna.cmd.peripheral.fiscal.print", "usbd",
     "plna.permission.USB_PERIPHERAL"},
    {"plna.cmd.system.network.get", "netd", "plna.permission.NETWORK"},
    {"plna.cmd.system.power.get", "powerd", "plna.permission.POWER_READ"},
    {"plna.cmd.packaged.install", "packaged", "plna.permission.SYSTEM_UPDATE"},
    {"plna.cmd.packaged.remove", "packaged", "plna.permission.SYSTEM_UPDATE"},
};

const std::unordered_map<std::string, std::string>& ShortToFull(std::string_view broker) {
  static const std::unordered_map<std::string, std::string> kIotd = {
      {"light.set", "plna.cmd.iot.light.set"},
      {"light.get", "plna.cmd.iot.light.get"},
      {"door.lock", "plna.cmd.iot.door.lock"},
      {"door.unlock", "plna.cmd.iot.door.unlock"},
      {"hvac.set", "plna.cmd.iot.hvac.set"},
      {"relay.set", "plna.cmd.iot.relay.set"},
      {"scene.apply", "plna.cmd.iot.scene.apply"},
  };
  static const std::unordered_map<std::string, std::string> kGpiod = {
      {"gpio.write", "plna.cmd.gpio.write"},
      {"set_pin", "plna.cmd.gpio.write"},
  };
  static const std::unordered_map<std::string, std::string> kDatad = {
      {"session.pc.get", "plna.cmd.session.pc.get"},
      {"session.pc.start", "plna.cmd.session.pc.start"},
      {"session.pc.stop", "plna.cmd.session.pc.stop"},
  };
  static const std::unordered_map<std::string, std::string> kEmpty;
  if (broker == "iotd") return kIotd;
  if (broker == "gpiod") return kGpiod;
  if (broker == "datad") return kDatad;
  return kEmpty;
}

}

const std::vector<CommandInfo>& BuiltinCommands() {
  static const std::vector<CommandInfo> kVec(std::begin(kCommands),
                                             std::end(kCommands));
  return kVec;
}

bool CommandKnown(std::string_view command_id) {
  return FindCommand(command_id).has_value();
}

std::optional<CommandInfo> FindCommand(std::string_view command_id) {
  for (const auto& c : kCommands) {
    if (c.id == command_id) return c;
  }
  return std::nullopt;
}

bool CommandBelongsToBroker(std::string_view command_id,
                            std::string_view broker) {
  const auto info = FindCommand(command_id);
  return info && info->broker == broker;
}

std::optional<std::string> ResolveCommandId(std::string_view broker,
                                             std::string_view method,
                                             std::string_view body_command) {
  if (!body_command.empty()) {
    if (!CommandBelongsToBroker(body_command, broker)) return std::nullopt;
    return std::string(body_command);
  }

  if (method.rfind("plna.cmd.", 0) == 0) {
    if (!CommandBelongsToBroker(method, broker)) return std::nullopt;
    return std::string(method);
  }

  if (method == "invoke") {
    return std::nullopt;
  }

  const auto& map = ShortToFull(broker);
  const auto it = map.find(std::string(method));
  if (it == map.end()) return std::nullopt;
  return it->second;
}

}
