#pragma once

#include <stddef.h>

#include "plna/sdk/version.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Frozen C ABI level PLNA_SDK_ABI_LEVEL (see version.h).
 *
 * Every call returns 0 on success and -1 on error. On error a message is
 * written into err, NUL-terminated and truncated to err_len - 1. A null err
 * or err_len of 0 skips that write.
 *
 * Calls that return a broker body write compact JSON into out_buf
 * (NUL-terminated when out_buf != NULL and out_cap > 0). *out_len is the
 * full JSON size and may be >= out_cap. On error, out_buf and *out_len are
 * left unchanged.
 */

const char* plna_sdk_version(void);

typedef struct plna_client plna_client;

plna_client* plna_client_create(const char* root, const char* token);
void plna_client_destroy(plna_client* client);

int plna_client_notify(
    plna_client* client, const char* title, const char* body, char* err, size_t err_len);

int plna_client_data_ensure_schema(plna_client* client,
                                   const char* sql,
                                   char* out_buf,
                                   size_t out_cap,
                                   size_t* out_len,
                                   char* err,
                                   size_t err_len);

/* params_json NULL or "" is {}. Invalid JSON returns -1 and does not call ipcd. */
int plna_client_data_exec(plna_client* client,
                          const char* sql,
                          const char* params_json,
                          char* out_buf,
                          size_t out_cap,
                          size_t* out_len,
                          char* err,
                          size_t err_len);

int plna_client_data_query(plna_client* client,
                           const char* sql,
                           char* out_buf,
                           size_t out_cap,
                           size_t* out_len,
                           char* err,
                           size_t err_len);

int plna_client_net_resolve(plna_client* client,
                            const char* host,
                            char* out_buf,
                            size_t out_cap,
                            size_t* out_len,
                            char* err,
                            size_t err_len);

/* path NULL is "/". The broker read is capped at 4096 bytes. */
int plna_client_http_get(plna_client* client,
                         const char* host,
                         const char* path,
                         char* out_buf,
                         size_t out_cap,
                         size_t* out_len,
                         char* err,
                         size_t err_len);

int plna_client_wifi_status(
    plna_client* client, char* out_buf, size_t out_cap, size_t* out_len, char* err, size_t err_len);

/* width or height <= 0 selects 640x480. */
int plna_client_camera_capture_still(plna_client* client,
                                     int width,
                                     int height,
                                     char* out_buf,
                                     size_t out_cap,
                                     size_t* out_len,
                                     char* err,
                                     size_t err_len);

int plna_client_voice_push_intent(
    plna_client* client, const char* transcript, const char* intent, char* err, size_t err_len);

int plna_client_voice_last_intent(
    plna_client* client, char* out_buf, size_t out_cap, size_t* out_len, char* err, size_t err_len);

int plna_client_ble_nearest(
    plna_client* client, char* out_buf, size_t out_cap, size_t* out_len, char* err, size_t err_len);

/* payload_json NULL or "" is {}. Invalid JSON returns -1 and does not call ipcd. */
int plna_client_mqtt_publish(
    plna_client* client, const char* topic, const char* payload_json, char* err, size_t err_len);

int plna_client_power_battery(
    plna_client* client, char* out_buf, size_t out_cap, size_t* out_len, char* err, size_t err_len);

int plna_client_loc_fix(
    plna_client* client, char* out_buf, size_t out_cap, size_t* out_len, char* err, size_t err_len);

/* hz <= 0 selects 440. */
int plna_client_audio_play_tone(plna_client* client, int hz, char* err, size_t err_len);

#ifdef __cplusplus
}
#endif
