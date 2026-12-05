#include <cassert>
#include <iostream>
#include <string>

#include "plna/catalog/commands.hpp"

int main() {
  assert(plna::catalog::CommandKnown("plna.cmd.iot.light.set"));
  assert(plna::catalog::CommandKnown("plna.cmd.gpio.write"));
  assert(!plna::catalog::CommandKnown("plna.cmd.shell.exec"));
  assert(!plna::catalog::CommandKnown("light.on"));

  auto light = plna::catalog::FindCommand("plna.cmd.iot.light.set");
  assert(light);
  assert(light->broker == "iotd");
  assert(light->permission == "plna.permission.IOT_CONTROL");

  auto r1 = plna::catalog::ResolveCommandId("iotd", "light.set", "");
  assert(r1 && *r1 == "plna.cmd.iot.light.set");

  auto r2 = plna::catalog::ResolveCommandId(
      "iotd", "invoke", "plna.cmd.iot.door.unlock");
  assert(r2 && *r2 == "plna.cmd.iot.door.unlock");

  auto bad = plna::catalog::ResolveCommandId("iotd", "apt.install", "");
  assert(!bad);

  auto cross = plna::catalog::ResolveCommandId("iotd", "invoke",
                                               "plna.cmd.gpio.write");
  assert(!cross);  // wrong broker

  auto gpio = plna::catalog::ResolveCommandId("gpiod", "set_pin", "");
  assert(gpio && *gpio == "plna.cmd.gpio.write");

  auto sess = plna::catalog::ResolveCommandId("datad", "session.pc.start", "");
  assert(sess && *sess == "plna.cmd.session.pc.start");
  auto sess_get =
      plna::catalog::ResolveCommandId("datad", "session.pc.get", "");
  assert(sess_get && *sess_get == "plna.cmd.session.pc.get");
  auto sess_stop =
      plna::catalog::ResolveCommandId("datad", "session.pc.stop", "");
  assert(sess_stop && *sess_stop == "plna.cmd.session.pc.stop");
  auto sess_cross = plna::catalog::ResolveCommandId(
      "datad", "invoke", "plna.cmd.iot.light.set");
  assert(!sess_cross);

  assert(plna::catalog::BuiltinCommands().size() >= 8);
  std::cout << "test_catalog ok commands="
            << plna::catalog::BuiltinCommands().size() << "\n";
  return 0;
}
