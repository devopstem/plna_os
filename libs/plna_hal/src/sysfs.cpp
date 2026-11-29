#include "plna/hal/sysfs.hpp"

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace plna::hal {
namespace {

std::string Trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
    s.pop_back();
  return s;
}

}  // namespace

std::optional<std::string> ReadTextFile(const std::string& path) {
  std::ifstream in(path);
  if (!in) return std::nullopt;
  std::ostringstream ss;
  ss << in.rdbuf();
  return Trim(ss.str());
}

std::optional<long> ReadLongFile(const std::string& path) {
  auto t = ReadTextFile(path);
  if (!t) return std::nullopt;
  try {
    return std::stol(*t);
  } catch (...) {
    return std::nullopt;
  }
}

BatteryInfo ProbeBattery() {
  BatteryInfo info;
  const fs::path root = "/sys/class/power_supply";
  if (!fs::exists(root)) {
    info.source = "stub";
    return info;
  }
  for (const auto& e : fs::directory_iterator(root)) {
    const auto type = ReadTextFile((e.path() / "type").string());
    if (!type || (*type != "Battery" && *type != "battery")) continue;
    info.present = true;
    info.name = e.path().filename().string();
    info.source = "sysfs";
    if (auto c = ReadLongFile((e.path() / "capacity").string())) {
      info.pct = static_cast<int>(*c);
    }
    if (auto st = ReadTextFile((e.path() / "status").string())) {
      info.status = *st;
      info.charging = (*st == "Charging" || *st == "Full");
    }
    break;
  }
  if (!info.present) info.source = "stub";
  return info;
}

nlohmann::json ListNetworkInterfaces() {
  nlohmann::json arr = nlohmann::json::array();
  const fs::path root = "/sys/class/net";
  if (!fs::exists(root)) return arr;
  for (const auto& e : fs::directory_iterator(root)) {
    const auto name = e.path().filename().string();
    nlohmann::json j{{"name", name}};
    if (auto oper = ReadTextFile((e.path() / "operstate").string()))
      j["operstate"] = *oper;
    if (fs::exists(e.path() / "wireless") ||
        fs::exists(e.path() / "phy80211"))
      j["type"] = "wifi";
    else if (name == "lo")
      j["type"] = "loopback";
    else if (name.rfind("wlan", 0) == 0)
      j["type"] = "wifi";
    else if (name.rfind("wwan", 0) == 0 || name.rfind("wwp", 0) == 0)
      j["type"] = "cellular";
    else
      j["type"] = "other";
    if (auto a = ReadTextFile((e.path() / "address").string())) j["mac"] = *a;
    arr.push_back(j);
  }
  return arr;
}

nlohmann::json ListUsbDevices() {
  nlohmann::json arr = nlohmann::json::array();
  const fs::path root = "/sys/bus/usb/devices";
  if (!fs::exists(root)) return arr;
  for (const auto& e : fs::directory_iterator(root)) {
    const auto id = e.path().filename().string();
    if (id.find(':') != std::string::npos) continue;  // interfaces
    auto vendor = ReadTextFile((e.path() / "idVendor").string());
    auto product = ReadTextFile((e.path() / "idProduct").string());
    if (!vendor || !product) continue;
    nlohmann::json j{{"sysfs_id", id},
                     {"vendor", *vendor},
                     {"product", *product},
                     {"mediated", true}};
    if (auto m = ReadTextFile((e.path() / "manufacturer").string()))
      j["manufacturer"] = *m;
    if (auto p = ReadTextFile((e.path() / "product").string()))
      j["product_name"] = *p;
    arr.push_back(j);
  }
  return arr;
}

nlohmann::json ListInputDevices() {
  nlohmann::json arr = nlohmann::json::array();
  const fs::path root = "/sys/class/input";
  if (!fs::exists(root)) return arr;
  for (const auto& e : fs::directory_iterator(root)) {
    const auto name = e.path().filename().string();
    if (name.rfind("event", 0) != 0) continue;
    nlohmann::json j{{"node", "/dev/input/" + name}};
    const auto dev = e.path() / "device" / "name";
    if (auto n = ReadTextFile(dev.string())) j["name"] = *n;
    arr.push_back(j);
  }
  return arr;
}

nlohmann::json ListSoundDevices() {
  nlohmann::json arr = nlohmann::json::array();
  if (fs::exists("/dev/snd")) {
    for (const auto& e : fs::directory_iterator("/dev/snd")) {
      arr.push_back({{"node", e.path().string()}});
    }
  }
  const bool pw = fs::exists("/run/user/" + std::to_string(::getuid()) +
                             "/pipewire-0") ||
                  fs::exists("/run/pipewire/pipewire-0");
  return nlohmann::json{{"alsa_nodes", arr},
                        {"pipewire_runtime", pw},
                        {"backend", pw ? "pipewire-available" : "alsa-or-none"}};
}

nlohmann::json ListGpioChips() {
  nlohmann::json j{{"sysfs_gpio", fs::exists("/sys/class/gpio")},
                   {"exported", nlohmann::json::array()}};
  if (!fs::exists("/sys/class/gpio")) return j;
  for (const auto& e : fs::directory_iterator("/sys/class/gpio")) {
    const auto n = e.path().filename().string();
    if (n.rfind("gpio", 0) == 0 && n != "gpiochip") {
      j["exported"].push_back(n);
    }
  }
  return j;
}

nlohmann::json ProbeBluetooth() {
  nlohmann::json j{{"sysfs", false}, {"adapters", nlohmann::json::array()}};
  if (fs::exists("/sys/class/bluetooth")) {
    j["sysfs"] = true;
    for (const auto& e : fs::directory_iterator("/sys/class/bluetooth")) {
      j["adapters"].push_back(e.path().filename().string());
    }
  }
  j["bluetoothctl"] = fs::exists("/usr/bin/bluetoothctl");
  return j;
}

nlohmann::json ProbeVideoNodes() {
  nlohmann::json arr = nlohmann::json::array();
  for (int i = 0; i < 16; ++i) {
    const auto p = "/dev/video" + std::to_string(i);
    if (fs::exists(p)) arr.push_back(p);
  }
  return arr;
}

nlohmann::json ProbeGnssNodes() {
  nlohmann::json arr = nlohmann::json::array();
  for (const char* p : {"/dev/gnss0", "/dev/ttyUSB0", "/dev/ttyACM0"}) {
    if (fs::exists(p)) arr.push_back(p);
  }
  return arr;
}

bool GpioExport(int pin, std::string& error) {
  const auto path = "/sys/class/gpio/gpio" + std::to_string(pin);
  if (fs::exists(path)) return true;
  std::ofstream out("/sys/class/gpio/export");
  if (!out) {
    error = "cannot open gpio export (need privileges?)";
    return false;
  }
  out << pin;
  out.close();
  if (!fs::exists(path)) {
    error = "export did not create " + path;
    return false;
  }
  return true;
}

bool GpioSetDirection(int pin, bool output, std::string& error) {
  const auto path =
      "/sys/class/gpio/gpio" + std::to_string(pin) + "/direction";
  std::ofstream out(path);
  if (!out) {
    error = "cannot set direction";
    return false;
  }
  out << (output ? "out" : "in");
  return true;
}

bool GpioWrite(int pin, bool high, std::string& error) {
  const auto path = "/sys/class/gpio/gpio" + std::to_string(pin) + "/value";
  std::ofstream out(path);
  if (!out) {
    error = "cannot write gpio value";
    return false;
  }
  out << (high ? "1" : "0");
  return true;
}

std::optional<bool> GpioRead(int pin) {
  auto t = ReadTextFile("/sys/class/gpio/gpio" + std::to_string(pin) + "/value");
  if (!t) return std::nullopt;
  return *t == "1";
}

}  // namespace plna::hal
