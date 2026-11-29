#pragma once

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace plna::hal {

std::optional<std::string> ReadTextFile(const std::string& path);
std::optional<long> ReadLongFile(const std::string& path);

struct BatteryInfo {
  bool present = false;
  std::string name;
  int pct = -1;
  bool charging = false;
  std::string status;
  std::string source;  // sysfs | stub
};

BatteryInfo ProbeBattery();

nlohmann::json ListNetworkInterfaces();
nlohmann::json ListUsbDevices();
nlohmann::json ListInputDevices();
nlohmann::json ListSoundDevices();
nlohmann::json ListGpioChips();  // /sys/class/gpio summary
nlohmann::json ProbeBluetooth();
nlohmann::json ProbeVideoNodes();
nlohmann::json ProbeGnssNodes();

// Sysfs GPIO (legacy). Returns false if kernel rejects export/direction.
bool GpioExport(int pin, std::string& error);
bool GpioSetDirection(int pin, bool output, std::string& error);
bool GpioWrite(int pin, bool high, std::string& error);
std::optional<bool> GpioRead(int pin);

}  // namespace plna::hal
