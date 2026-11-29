#include <cstring>
#include <iostream>
#include <string>

#include "plna/sdk/c_api.h"
#include "plna/sdk/client.hpp"

namespace {

char err[256];
char out[64];
size_t out_len = 0;

int Fail(const char* what) {
  std::cerr << "test_sdk_abi: " << what << " err=[" << err << "]\n";
  return 1;
}

}  // namespace

#define EXPECT_FAIL(expr)                                                    \
  do {                                                                       \
    err[0] = '\0';                                                           \
    if ((expr) != -1 || err[0] == '\0') return Fail(#expr);                  \
  } while (0)

#define EXPECT_HAS(expr, needle)                                             \
  do {                                                                       \
    err[0] = '\0';                                                           \
    if ((expr) != -1 || std::strstr(err, (needle)) == nullptr)               \
      return Fail(#expr);                                                    \
  } while (0)

int main() {
  static_assert(PLNA_SDK_ABI_LEVEL == 1);
  if (std::strcmp(plna_sdk_version(), "1.0.0") != 0) return Fail("version");
  if (plna::sdk::Client::Version() != plna_sdk_version())
    return Fail("cxx/c version");

  if (plna_client_create(nullptr, "tok") != nullptr) return Fail("create root");
  if (plna_client_create("/no/such/plna/root", nullptr) != nullptr)
    return Fail("create token");
  plna_client_destroy(nullptr);

  char tiny[4];
  std::memset(tiny, 'Z', sizeof tiny);
  if (plna_client_notify(nullptr, "t", "b", tiny, sizeof tiny) != -1)
    return Fail("tiny err rc");
  if (tiny[sizeof tiny - 1] != '\0' || tiny[0] == '\0') return Fail("tiny err");
  if (plna_client_notify(nullptr, "t", "b", nullptr, 0) != -1)
    return Fail("null err");

  EXPECT_FAIL(plna_client_notify(nullptr, "t", "b", err, sizeof err));
  EXPECT_FAIL(plna_client_data_ensure_schema(nullptr, "create table t(id int)",
                                             out, sizeof out, &out_len, err,
                                             sizeof err));
  EXPECT_FAIL(plna_client_data_exec(nullptr, "insert into t values (1)", "{}",
                                    out, sizeof out, &out_len, err, sizeof err));
  EXPECT_FAIL(
      plna_client_data_query(nullptr, "select 1", out, sizeof out, &out_len, err,
                             sizeof err));
  EXPECT_FAIL(plna_client_net_resolve(nullptr, "localhost", out, sizeof out,
                                      &out_len, err, sizeof err));
  EXPECT_FAIL(plna_client_http_get(nullptr, "h", "/", out, sizeof out, &out_len,
                                   err, sizeof err));
  EXPECT_FAIL(
      plna_client_wifi_status(nullptr, out, sizeof out, &out_len, err, sizeof err));
  EXPECT_FAIL(plna_client_camera_capture_still(nullptr, 0, 0, out, sizeof out,
                                               &out_len, err, sizeof err));
  EXPECT_FAIL(plna_client_voice_push_intent(nullptr, "hi", "plna.intent.ping",
                                            err, sizeof err));
  EXPECT_FAIL(plna_client_voice_last_intent(nullptr, out, sizeof out, &out_len,
                                            err, sizeof err));
  EXPECT_FAIL(
      plna_client_ble_nearest(nullptr, out, sizeof out, &out_len, err, sizeof err));
  EXPECT_FAIL(plna_client_mqtt_publish(nullptr, "plna/test", "{}", err, sizeof err));
  EXPECT_FAIL(plna_client_power_battery(nullptr, out, sizeof out, &out_len, err,
                                        sizeof err));
  EXPECT_FAIL(
      plna_client_loc_fix(nullptr, out, sizeof out, &out_len, err, sizeof err));
  EXPECT_FAIL(plna_client_audio_play_tone(nullptr, 0, err, sizeof err));

  plna_client* client = plna_client_create("/no/such/plna/root", "token");
  if (!client) return Fail("create");

  EXPECT_HAS(plna_client_http_get(client, nullptr, "/", out, sizeof out, &out_len,
                                  err, sizeof err),
             "bad args");

  std::memset(out, 'B', sizeof out);
  out_len = 42;
  EXPECT_HAS(plna_client_data_exec(client, "select 1", "{", out, sizeof out,
                                   &out_len, err, sizeof err),
             "parse error");
  if (std::strstr(err, "connect failed") != nullptr) return Fail("exec parsed");
  if (out[0] != 'B' || out_len != 42) return Fail("exec clobber");

  EXPECT_HAS(plna_client_mqtt_publish(client, "plna/test", "not-json", err,
                                      sizeof err),
             "parse error");

  std::memset(out, 'C', sizeof out);
  out_len = 7;
  EXPECT_HAS(plna_client_data_exec(client, "select 1", nullptr, out, sizeof out,
                                   &out_len, err, sizeof err),
             "connect failed");
  if (out[0] != 'C' || out[sizeof out - 1] != 'C' || out_len != 7)
    return Fail("connect clobber");

  EXPECT_HAS(plna_client_notify(client, "hi", "there", err, sizeof err),
             "connect failed");
  EXPECT_HAS(plna_client_wifi_status(client, out, sizeof out, &out_len, err,
                                     sizeof err),
             "connect failed");
  EXPECT_HAS(plna_client_camera_capture_still(client, 0, 0, out, sizeof out,
                                              &out_len, err, sizeof err),
             "connect failed");
  EXPECT_HAS(plna_client_audio_play_tone(client, 0, err, sizeof err),
             "connect failed");
  EXPECT_HAS(plna_client_voice_push_intent(client, nullptr, nullptr, err,
                                           sizeof err),
             "connect failed");
  EXPECT_HAS(plna_client_data_query(client, "select 1", nullptr, 0, nullptr, err,
                                    sizeof err),
             "connect failed");

  plna_client_destroy(client);

  plna::sdk::Client cxx("/no/such/plna/root", "token");
  const plna::sdk::Result fix = cxx.LocFix();
  if (fix.ok || fix.error.find("connect failed") == std::string::npos)
    return Fail("cxx LocFix");
  const plna::sdk::Result tone = cxx.AudioPlayTone();
  if (tone.ok || tone.error.empty()) return Fail("cxx AudioPlayTone");

  std::cout << "test_sdk_abi OK\n";
  return 0;
}
