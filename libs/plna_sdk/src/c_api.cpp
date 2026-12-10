#include "plna/sdk/c_api.h"

#include <cstdio>
#include <cstring>
#include <exception>
#include <string>

#include "plna/sdk/client.hpp"

struct plna_client {
  plna::sdk::Client impl;
  explicit plna_client(std::string root, std::string token)
      : impl(std::move(root), std::move(token)) {}
};

namespace {

void SetErr(char* err, size_t err_len, const std::string& msg) {
  if (!err || err_len == 0)
    return;
  std::snprintf(err, err_len, "%s", msg.c_str());
}

void WriteJson(const nlohmann::json& body, char* out_buf, size_t out_cap, size_t* out_len) {
  const std::string dump = body.dump();
  if (out_len)
    *out_len = dump.size();
  if (!out_buf || out_cap == 0)
    return;
  const size_t n = dump.size() < out_cap - 1 ? dump.size() : out_cap - 1;
  std::memcpy(out_buf, dump.data(), n);
  out_buf[n] = '\0';
}

int Fail(char* err, size_t err_len, const std::string& msg) {
  SetErr(err, err_len, msg.empty() ? "error" : msg);
  return -1;
}

int OkStatus(const plna::sdk::Result& r, char* err, size_t err_len) {
  if (!r.ok)
    return Fail(err, err_len, r.error);
  return 0;
}

int OkBody(const plna::sdk::Result& r,
           char* out_buf,
           size_t out_cap,
           size_t* out_len,
           char* err,
           size_t err_len) {
  if (!r.ok)
    return Fail(err, err_len, r.error);
  WriteJson(r.body, out_buf, out_cap, out_len);
  return 0;
}

bool RequireClient(const plna_client* client, char* err, size_t err_len) {
  if (client)
    return true;
  SetErr(err, err_len, "null client");
  return false;
}

bool ParseJson(const char* text, nlohmann::json& out, char* err, size_t err_len) {
  if (!text || text[0] == '\0') {
    out = nlohmann::json::object();
    return true;
  }
  try {
    out = nlohmann::json::parse(text);
  } catch (const std::exception& ex) {
    SetErr(err, err_len, ex.what());
    return false;
  }
  return true;
}

const char* OrEmpty(const char* text) {
  return text ? text : "";
}

}  // namespace

extern "C" {

const char* plna_sdk_version(void) {
  return PLNA_SDK_VERSION_STRING;
}

plna_client* plna_client_create(const char* root, const char* token) {
  if (!root || !token)
    return nullptr;
  try {
    return new plna_client(root, token);
  } catch (...) {
    return nullptr;
  }
}

void plna_client_destroy(plna_client* client) {
  delete client;
}

int plna_client_notify(
    plna_client* client, const char* title, const char* body, char* err, size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkStatus(client->impl.Notify(OrEmpty(title), OrEmpty(body)), err, err_len);
}

int plna_client_data_ensure_schema(plna_client* client,
                                   const char* sql,
                                   char* out_buf,
                                   size_t out_cap,
                                   size_t* out_len,
                                   char* err,
                                   size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(
      client->impl.DataEnsureSchema(OrEmpty(sql)), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_data_exec(plna_client* client,
                          const char* sql,
                          const char* params_json,
                          char* out_buf,
                          size_t out_cap,
                          size_t* out_len,
                          char* err,
                          size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  nlohmann::json params;
  if (!ParseJson(params_json, params, err, err_len))
    return -1;
  return OkBody(
      client->impl.DataExec(OrEmpty(sql), params), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_data_query(plna_client* client,
                           const char* sql,
                           char* out_buf,
                           size_t out_cap,
                           size_t* out_len,
                           char* err,
                           size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.DataQuery(OrEmpty(sql)), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_net_resolve(plna_client* client,
                            const char* host,
                            char* out_buf,
                            size_t out_cap,
                            size_t* out_len,
                            char* err,
                            size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.NetResolve(OrEmpty(host)), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_http_get(plna_client* client,
                         const char* host,
                         const char* path,
                         char* out_buf,
                         size_t out_cap,
                         size_t* out_len,
                         char* err,
                         size_t err_len) {
  if (!client || !host)
    return Fail(err, err_len, "bad args");
  /* Frozen: the C wrapper asks netd for at most 4096 bytes. */
  return OkBody(client->impl.NetHttpGet(host, path ? path : "/", 4096),
                out_buf,
                out_cap,
                out_len,
                err,
                err_len);
}

int plna_client_wifi_status(plna_client* client,
                            char* out_buf,
                            size_t out_cap,
                            size_t* out_len,
                            char* err,
                            size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.WifiStatus(), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_camera_capture_still(plna_client* client,
                                     int width,
                                     int height,
                                     char* out_buf,
                                     size_t out_cap,
                                     size_t* out_len,
                                     char* err,
                                     size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  const int w = width > 0 ? width : 640;
  const int h = height > 0 ? height : 480;
  return OkBody(client->impl.CameraCaptureStill(w, h), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_voice_push_intent(
    plna_client* client, const char* transcript, const char* intent, char* err, size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkStatus(
      client->impl.VoicePushIntent(OrEmpty(transcript), intent ? intent : "plna.intent.unknown"),
      err,
      err_len);
}

int plna_client_voice_last_intent(plna_client* client,
                                  char* out_buf,
                                  size_t out_cap,
                                  size_t* out_len,
                                  char* err,
                                  size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.VoiceLastIntent(), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_ble_nearest(plna_client* client,
                            char* out_buf,
                            size_t out_cap,
                            size_t* out_len,
                            char* err,
                            size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.BleNearest(), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_mqtt_publish(
    plna_client* client, const char* topic, const char* payload_json, char* err, size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  nlohmann::json payload;
  if (!ParseJson(payload_json, payload, err, err_len))
    return -1;
  return OkStatus(client->impl.MqttPublish(OrEmpty(topic), payload), err, err_len);
}

int plna_client_power_battery(plna_client* client,
                              char* out_buf,
                              size_t out_cap,
                              size_t* out_len,
                              char* err,
                              size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.PowerBattery(), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_loc_fix(plna_client* client,
                        char* out_buf,
                        size_t out_cap,
                        size_t* out_len,
                        char* err,
                        size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  return OkBody(client->impl.LocFix(), out_buf, out_cap, out_len, err, err_len);
}

int plna_client_audio_play_tone(plna_client* client, int hz, char* err, size_t err_len) {
  if (!RequireClient(client, err, err_len))
    return -1;
  const int tone = hz > 0 ? hz : 440;
  return OkStatus(client->impl.AudioPlayTone(tone), err, err_len);
}
}
