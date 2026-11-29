#include <cassert>
#include <iostream>

#include "plna/hal/sysfs.hpp"

int main() {
  auto b = plna::hal::ProbeBattery();
  assert(!b.source.empty());
  auto ifaces = plna::hal::ListNetworkInterfaces();
  assert(ifaces.is_array());
  auto usb = plna::hal::ListUsbDevices();
  assert(usb.is_array());
  auto inp = plna::hal::ListInputDevices();
  assert(inp.is_array());
  auto snd = plna::hal::ListSoundDevices();
  assert(snd.contains("backend"));
  auto bt = plna::hal::ProbeBluetooth();
  assert(bt.contains("sysfs"));
  std::cout << "test_hal OK battery_hal=" << b.source
            << " ifaces=" << ifaces.size() << " usb=" << usb.size()
            << " input=" << inp.size() << "\n";
  return 0;
}
