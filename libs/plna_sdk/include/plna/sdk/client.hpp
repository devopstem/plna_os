#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/sdk/version.h"

namespace plna::sdk {

struct Result {
  bool ok = false;
  std::string error;
  nlohmann::json body = nlohmann::json::object();
};

// High-level app client — the only supported way for .plna apps to reach
// system brokers. Never open sockets/V4L2/GPIO from app code.
//
// ABI freeze: SDK ABI 1.0 (PLNA_SDK_ABI_LEVEL 1). Method names below stay
// stable. Version() returns PLNA_SDK_VERSION_STRING ("1.0.0"). The C
// contract is plna/sdk/c_api.h.
class Client {
 public:
  Client(std::string root, std::string token);

  const std::string& root() const { return root_; }

  Result Call(std::string_view service,
              std::string_view method,
              std::string_view need_perm,
              const nlohmann::json& body = {});

  // Typed helpers (map 1:1 to brokers + permissions).
  Result Notify(std::string_view title, std::string_view body);
  Result DataEnsureSchema(std::string_view sql);
  Result DataExec(std::string_view sql, const nlohmann::json& params = {});
  Result DataQuery(std::string_view sql);
  Result NetResolve(std::string_view host);
  Result NetHttpGet(std::string_view host, std::string_view path = "/", int max_bytes = 65536);
  Result WifiStatus();
  Result CameraCaptureStill(int width = 640, int height = 480);
  Result VoicePushIntent(std::string_view transcript,
                         std::string_view intent,
                         const nlohmann::json& slots = {});
  Result VoiceLastIntent();
  Result BleNearest();
  Result MqttPublish(std::string_view topic, const nlohmann::json& payload);
  Result GpioSetPin(int number, bool value);
  Result UsbListDevices();
  Result UsbReadScale(std::string_view id = "scale-0");
  Result PowerBattery();
  Result PowerSetSaver(bool enabled);
  Result LocFix();
  Result AudioPlayTone(int hz = 440);
  Result InputGetCalib();
  Result UpdateStatus();

  // SDK ABI version, PLNA_SDK_VERSION_STRING.
  static std::string Version();

 private:
  std::string root_;
  std::string token_;
  std::uint64_t seq_ = 0;
};

}  // namespace plna::sdk
