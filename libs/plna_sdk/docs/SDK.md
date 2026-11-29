# PLNA App SDK — frozen ABI 1.0

Status: **frozen** for PLNA OS 0.14–0.15. SDK ABI version is `1.0.0`. `PLNA_SDK_ABI_LEVEL` is `1`.

`Client::Version()` and `plna_sdk_version()` return this ABI version. Manifest fields `sdk_min` and `sdk_target` store `PLNA_SDK_ABI_LEVEL`. Packages built for this freeze use `1`.

| Macro | Value |
|-------|-------|
| `PLNA_SDK_VERSION_MAJOR` | 1 |
| `PLNA_SDK_VERSION_MINOR` | 0 |
| `PLNA_SDK_VERSION_PATCH` | 0 |
| `PLNA_SDK_ABI_LEVEL` | 1 |
| `PLNA_SDK_VERSION_STRING` | `"1.0.0"` |

Header: `plna/sdk/version.h`.

Stability:

- **PATCH** — fixes that keep every signature and the rules in this document.
- **MINOR** — new C functions on ABI level 1. Existing names stay.
- **MAJOR** and **`PLNA_SDK_ABI_LEVEL`** — a signature change or a change to the `0` / `-1` error convention. Bump both together.

## How apps talk to the OS

Apps reach brokers only through `libplna_sdk` → **ipcd** → the C++ broker (`netd`, `notifd`, `datad`, `voiced`, …). App code does not open sockets, `wpa_supplicant`, V4L2, MQTT client libraries, or GPIO sysfs.

1. The signed `.plna` manifest lists `permissions` and `ipc_imports` (for example `plna.service.notifd/v1`).
2. The launcher passes a short-lived **capability token** when the app starts.
3. The SDK opens the ipcd Unix socket under the sysroot `root`, attaches `token`, and issues the RPC.

If the token or MAC policy refuses a call, ipcd returns an error. There is no second path to the hardware.

`root` is the sysroot passed to `plna_client_create` / `Client`. `token` is the capability string from securityd (a sealed memfd token), passed on every call.

## C ABI

Header: `plna/sdk/c_api.h`. Link `libplna_sdk`.

Lifecycle:

- `plna_client* plna_client_create(const char* root, const char* token)` — `NULL` if `root` or `token` is `NULL`.
- `void plna_client_destroy(plna_client* client)` — `NULL` is safe.
- `const char* plna_sdk_version(void)` — `"1.0.0"`.

### Error and JSON convention

Every call below returns **`0`** on success and **`-1`** on error.

- `err` receives a NUL-terminated message, truncated to `err_len - 1`.
- A `NULL` `err` or `err_len == 0` skips the write. The function still returns `-1`.
- JSON calls write the broker body as compact UTF-8 JSON into `out_buf`.
- When `out_buf != NULL` and `out_cap > 0`, the copy is NUL-terminated and at most `out_cap - 1` bytes.
- `*out_len` is the full JSON size and may be `>= out_cap`, so the caller can size a second buffer.
- On error, `out_buf` and `*out_len` are left unchanged.

`NULL` text arguments other than those called out below become empty strings. `params_json` and `payload_json` of `NULL` or `""` become `{}`. Invalid JSON returns `-1` and does not call ipcd.

### Frozen entry points

| C function | C++ method | Broker | Permission |
|------------|------------|--------|------------|
| `plna_client_notify` | `Notify` | `notifd` `post` | `plna.permission.NOTIFY` |
| `plna_client_data_ensure_schema` | `DataEnsureSchema` | `datad` `ensure_schema` | `plna.permission.DATA_WRITE` |
| `plna_client_data_exec` | `DataExec` | `datad` `exec` | `plna.permission.DATA_WRITE` |
| `plna_client_data_query` | `DataQuery` | `datad` `query` | `plna.permission.DATA_READ` |
| `plna_client_net_resolve` | `NetResolve` | `netd` `resolve` | `plna.permission.NETWORK` |
| `plna_client_http_get` | `NetHttpGet` | `netd` `http_get` | `plna.permission.NETWORK` |
| `plna_client_wifi_status` | `WifiStatus` | `netd` `wifi_status` | `plna.permission.NETWORK` |
| `plna_client_camera_capture_still` | `CameraCaptureStill` | `camerad` `capture_still` | `plna.permission.CAMERA` |
| `plna_client_voice_push_intent` | `VoicePushIntent` | `voiced` `push_intent` | `plna.permission.VOICE_LISTEN` |
| `plna_client_voice_last_intent` | `VoiceLastIntent` | `voiced` `last_intent` | `plna.permission.VOICE_LISTEN` |
| `plna_client_ble_nearest` | `BleNearest` | `bled` `nearest` | `plna.permission.BLUETOOTH_SCAN` |
| `plna_client_mqtt_publish` | `MqttPublish` | `mqttd` `publish` | `plna.permission.IOT_MQTT` |
| `plna_client_power_battery` | `PowerBattery` | `powerd` `battery` | `plna.permission.POWER_READ` |
| `plna_client_loc_fix` | `LocFix` | `locd` `fix` | `plna.permission.LOCATION` |
| `plna_client_audio_play_tone` | `AudioPlayTone` | `audiod` `play_tone` | `plna.permission.AUDIO_PLAY` |

Service names are `plna.service.<broker>/v1`. The permission must be in the manifest and in the capability token.

Details pinned at this level:

- `plna_client_http_get`: `path == NULL` means `"/"`. The C call asks netd for at most **4096** bytes. C++ `NetHttpGet` still defaults to 65536.
- `plna_client_voice_push_intent`: `intent == NULL` means `"plna.intent.unknown"`. Slots are `{}`. C++ `VoicePushIntent` accepts a slots object.
- `plna_client_camera_capture_still`: `width <= 0` or `height <= 0` selects **640×480**.
- `plna_client_audio_play_tone`: `hz <= 0` selects **440**.
- JSON out buffers: `data_ensure_schema`, `data_exec`, `data_query`, `net_resolve`, `http_get`, `wifi_status`, `camera_capture_still`, `voice_last_intent`, `ble_nearest`, `power_battery`, `loc_fix`.
- Status only (no out buffer): `notify`, `voice_push_intent`, `mqtt_publish`, `audio_play_tone`.

## C++ client

Header: `plna/sdk/client.hpp`. Same brokers and the same ipcd transport as the C ABI. Method names in that header are frozen with this level.

These C++ helpers stay on `Client` and are **outside** the C / JNI export list for ABI 1.0:

| C++ method | Broker | Permission |
|------------|--------|------------|
| `GpioSetPin` | `gpiod` `set_pin` | `plna.permission.GPIO_CONTROL` |
| `UsbListDevices` | `usbd` `list_devices` | `plna.permission.USB_PERIPHERAL` |
| `UsbReadScale` | `usbd` `read_scale` | `plna.permission.USB_PERIPHERAL` |
| `PowerSetSaver` | `powerd` `set_saver` | `plna.permission.POWER_HINT` |
| `InputGetCalib` | `inputd` `get_calib` | `plna.permission.DATA_READ` |
| `UpdateStatus` | `updated` `status` | `plna.permission.SYSTEM_UPDATE` |

`Result` is `{ ok, error, body }`. `Call` is the shared RPC used by the helpers.

## Kotlin / JNI

`com.plna.sdk.PlnaClient` (`libs/plna_sdk/jni/PlnaClient.kt`) mirrors the C entry points. ART loads `libplna_sdk_jni.so` on the first native call.

- Each method returns the C code: `0` or `-1`.
- JSON methods write into the `ByteArray` the caller supplies. The array is not resized.
- `PlnaClient.sdkVersion()` is `plna_sdk_version()`.
- `create(root, token)` returns null when `plna_client_create` does.

The checked-in JNI prototypes are `jni/com_plna_sdk_PlnaClient.h`.

## `.plna` packages

A `.plna` file is a signed squashfs image plus a manifest (`plna_format`, `package`, `entry` / `entry_native`, permissions, `ipc_imports`, resources, seccomp). Production devices install packages from an allowed publisher. First-party packages use publisher `devopstem`.

`sdk_min` / `sdk_target` are integers and mean `PLNA_SDK_ABI_LEVEL`. An app with `sdk_min` of `1` runs on this freeze.

## Layout

```
libs/plna_sdk/
  include/plna/sdk/version.h   # ABI 1.0 numbers
  include/plna/sdk/c_api.h     # frozen C ABI
  include/plna/sdk/client.hpp  # frozen C++ method names
  src/client.cpp               # ipcd calls
  src/c_api.cpp                # C ABI over Client
  jni/                         # PlnaClient.kt + JNI prototypes
```
