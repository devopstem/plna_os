#include "plna/sdk/client.hpp"

#include "plna/ipc/client.hpp"

namespace plna::sdk {

Client::Client(std::string root, std::string token)
    : root_(std::move(root)), token_(std::move(token)) {}

std::string Client::Version() { return PLNA_SDK_VERSION_STRING; }

Result Client::Call(std::string_view service, std::string_view method,
                    std::string_view need_perm, const nlohmann::json& body) {
  Result out;
  try {
    plna::ipc::Request req{
        .id = "sdk-" + std::to_string(++seq_),
        .token = token_,
        .service = std::string(service),
        .method = std::string(method),
        .need_perm = std::string(need_perm),
        .body = body,
    };
    plna::ipc::Client ipc(plna::ipc::DefaultIpcdSocket(root_));
    auto resp = ipc.Call(req);
    out.ok = resp.ok;
    out.body = resp.body;
    if (!resp.ok) out.error = resp.error.value_or("unknown");
  } catch (const std::exception& ex) {
    out.ok = false;
    out.error = ex.what();
  }
  return out;
}

Result Client::Notify(std::string_view title, std::string_view body) {
  return Call("plna.service.notifd/v1", "post", "plna.permission.NOTIFY",
              {{"title", title}, {"body", body}});
}

Result Client::DataEnsureSchema(std::string_view sql) {
  return Call("plna.service.datad/v1", "ensure_schema",
              "plna.permission.DATA_WRITE", {{"sql", sql}});
}

Result Client::DataExec(std::string_view sql, const nlohmann::json& params) {
  return Call("plna.service.datad/v1", "exec", "plna.permission.DATA_WRITE",
              {{"sql", sql}, {"params", params}});
}

Result Client::DataQuery(std::string_view sql) {
  return Call("plna.service.datad/v1", "query", "plna.permission.DATA_READ",
              {{"sql", sql}});
}

Result Client::NetResolve(std::string_view host) {
  return Call("plna.service.netd/v1", "resolve", "plna.permission.NETWORK",
              {{"host", host}});
}

Result Client::NetHttpGet(std::string_view host, std::string_view path,
                          int max_bytes) {
  return Call("plna.service.netd/v1", "http_get", "plna.permission.NETWORK",
              {{"host", host}, {"path", path}, {"max_bytes", max_bytes}});
}

Result Client::WifiStatus() {
  return Call("plna.service.netd/v1", "wifi_status", "plna.permission.NETWORK");
}

Result Client::CameraCaptureStill(int width, int height) {
  return Call("plna.service.camerad/v1", "capture_still",
              "plna.permission.CAMERA",
              {{"width", width}, {"height", height}});
}

Result Client::VoicePushIntent(std::string_view transcript,
                               std::string_view intent,
                               const nlohmann::json& slots) {
  return Call("plna.service.voiced/v1", "push_intent",
              "plna.permission.VOICE_LISTEN",
              {{"transcript", transcript},
               {"intent", intent},
               {"slots", slots}});
}

Result Client::VoiceLastIntent() {
  return Call("plna.service.voiced/v1", "last_intent",
              "plna.permission.VOICE_LISTEN");
}

Result Client::BleNearest() {
  return Call("plna.service.bled/v1", "nearest",
              "plna.permission.BLUETOOTH_SCAN");
}

Result Client::MqttPublish(std::string_view topic,
                           const nlohmann::json& payload) {
  return Call("plna.service.mqttd/v1", "publish", "plna.permission.IOT_MQTT",
              {{"topic", topic}, {"payload", payload}});
}

Result Client::GpioSetPin(int number, bool value) {
  return Call("plna.service.gpiod/v1", "set_pin",
              "plna.permission.GPIO_CONTROL",
              {{"number", number}, {"value", value}});
}

Result Client::UsbListDevices() {
  return Call("plna.service.usbd/v1", "list_devices",
              "plna.permission.USB_PERIPHERAL");
}

Result Client::UsbReadScale(std::string_view id) {
  return Call("plna.service.usbd/v1", "read_scale",
              "plna.permission.USB_PERIPHERAL", {{"id", id}});
}

Result Client::PowerBattery() {
  return Call("plna.service.powerd/v1", "battery", "plna.permission.POWER_READ");
}

Result Client::PowerSetSaver(bool enabled) {
  return Call("plna.service.powerd/v1", "set_saver", "plna.permission.POWER_HINT",
              {{"enabled", enabled}});
}

Result Client::LocFix() {
  return Call("plna.service.locd/v1", "fix", "plna.permission.LOCATION");
}

Result Client::AudioPlayTone(int hz) {
  return Call("plna.service.audiod/v1", "play_tone", "plna.permission.AUDIO_PLAY",
              {{"hz", hz}});
}

Result Client::InputGetCalib() {
  // Scaffold: treat calib as read-only device config (DATA_READ).
  return Call("plna.service.inputd/v1", "get_calib", "plna.permission.DATA_READ");
}

Result Client::UpdateStatus() {
  return Call("plna.service.updated/v1", "status",
              "plna.permission.SYSTEM_UPDATE");
}

}  // namespace plna::sdk
