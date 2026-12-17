#include "plna/ipc/capability.hpp"

#include <chrono>
#include <cstdlib>
#include <unordered_map>

#include <nlohmann/json.hpp>

#include "plna/crypto/hash.hpp"

namespace plna::ipc {
namespace {

using json = nlohmann::json;

std::string HmacHex(std::string_view body, std::string_view secret) {
  return plna::crypto::HmacSha512Hex(secret, body);
}

}  // namespace

std::string DefaultIpcSecret() {
  if (const char* env = std::getenv("PLNA_IPC_SECRET")) {
    if (*env)
      return env;
  }
  return std::string(kScaffoldIpcSecret);
}

bool DemoModeExact() {
  const char* demo = std::getenv("PLNA_DEMO");
  return demo && demo[0] == '1' && demo[1] == '\0';
}

bool ScaffoldIpcSecretAllowed(std::string_view secret) {
  if (secret != kScaffoldIpcSecret)
    return true;
  return DemoModeExact();
}

std::string MintToken(const CapabilityToken& claims, std::string_view secret) {
  json j;
  j["id"] = claims.id;
  j["package"] = claims.package;
  j["permissions"] = claims.permissions;
  j["expires_unix"] = claims.expires_unix;
  j["audience"] = claims.audience;
  const std::string body = j.dump();
  return body + "." + HmacHex(body, secret);
}

bool VerifyToken(std::string_view token, std::string_view secret, CapabilityToken& out_claims) {
  const auto dot = token.rfind('.');
  if (dot == std::string_view::npos || dot == 0 || dot + 1 >= token.size()) {
    return false;
  }
  const auto body = token.substr(0, dot);
  const auto mac = token.substr(dot + 1);
  const auto expect = HmacHex(body, secret);
  if (!plna::crypto::SecureEqual(expect, mac)) {
    return false;
  }
  try {
    json j = json::parse(std::string(body));
    out_claims.id = j.at("id").get<std::string>();
    out_claims.package = j.at("package").get<std::string>();
    out_claims.permissions = j.at("permissions").get<std::vector<std::string>>();
    out_claims.expires_unix = j.at("expires_unix").get<std::uint64_t>();
    out_claims.audience = j.value("audience", "");
  } catch (...) {
    return false;
  }

  const auto now =
      static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
  return out_claims.expires_unix > now;
}

bool TokenAllows(const CapabilityToken& tok, std::string_view permission) {
  for (const auto& p : tok.permissions) {
    if (p == permission)
      return true;
  }
  return false;
}

bool AudienceAllows(std::string_view audience, std::string_view service) {
  if (audience.empty())
    return false;
  if (audience == service)
    return true;
  if (audience == "plna.service.*" && service.rfind("plna.service.", 0) == 0) {
    return true;
  }
  return false;
}

std::optional<std::string> RequiredPermission(std::string_view service, std::string_view method) {
  // Key: "service\0method" via string concat with '\n' separator.
  static const std::unordered_map<std::string, std::string> kMap = {
      {"plna.service.datad/v1\nensure_schema", "plna.permission.DATA_WRITE"},
      {"plna.service.datad/v1\nexec", "plna.permission.DATA_WRITE"},
      {"plna.service.datad/v1\nquery", "plna.permission.DATA_READ"},
      {"plna.service.datad/v1\nsession.pc.get", "plna.permission.SESSION_READ"},
      {"plna.service.datad/v1\nsession.pc.start", "plna.permission.SESSION_WRITE"},
      {"plna.service.datad/v1\nsession.pc.stop", "plna.permission.SESSION_WRITE"},
      {"plna.service.notifd/v1\npost", "plna.permission.NOTIFY"},
      {"plna.service.notifd/v1\nstatus", "plna.permission.NOTIFY"},
      {"plna.service.netd/v1\nstatus", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nresolve", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nhttp_get", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nhttp_get_hub", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nifaces", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_status", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_list_trusted", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_scan", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_connect_trusted", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_forget", "plna.permission.NETWORK"},
      {"plna.service.netd/v1\nwifi_failover", "plna.permission.NETWORK"},
      {"plna.service.camerad/v1\nstatus", "plna.permission.CAMERA"},
      {"plna.service.camerad/v1\nlist_devices", "plna.permission.CAMERA"},
      {"plna.service.camerad/v1\ncapture_still", "plna.permission.CAMERA"},
      {"plna.service.camerad/v1\ndecode_qr", "plna.permission.CAMERA_SCAN"},
      {"plna.service.voiced/v1\nstatus", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\nlisten_start", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\nlisten_stop", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\npush_intent", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\nlast_intent", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\nutterance", "plna.permission.VOICE_LISTEN"},
      {"plna.service.voiced/v1\nspeak", "plna.permission.VOICE_LISTEN"},
      {"plna.service.aid/v1\nstatus", "plna.permission.VOICE_LISTEN"},
      {"plna.service.aid/v1\ncomplete_intent", "plna.permission.VOICE_LISTEN"},
      {"plna.service.bled/v1\nstatus", "plna.permission.BLUETOOTH_SCAN"},
      {"plna.service.bled/v1\nscan_start", "plna.permission.BLUETOOTH_SCAN"},
      {"plna.service.bled/v1\nscan_stop", "plna.permission.BLUETOOTH_SCAN"},
      {"plna.service.bled/v1\nlist_beacons", "plna.permission.BLUETOOTH_SCAN"},
      {"plna.service.bled/v1\nnearest", "plna.permission.BLUETOOTH_SCAN"},
      {"plna.service.mqttd/v1\nstatus", "plna.permission.IOT_MQTT"},
      {"plna.service.mqttd/v1\nlist_allow", "plna.permission.IOT_MQTT"},
      {"plna.service.mqttd/v1\npublish", "plna.permission.IOT_MQTT"},
      {"plna.service.mqttd/v1\nsimulate_telemetry", "plna.permission.IOT_MQTT"},
      {"plna.service.mqttd/v1\npoll", "plna.permission.IOT_MQTT"},
      {"plna.service.mqttd/v1\nprobe_broker", "plna.permission.IOT_MQTT"},
      {"plna.service.iotd/v1\nstatus", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nlist_devices", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\ninvoke", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nlight.set", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nlight.get", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\ndoor.lock", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\ndoor.unlock", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nhvac.set", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nrelay.set", "plna.permission.IOT_CONTROL"},
      {"plna.service.iotd/v1\nscene.apply", "plna.permission.IOT_CONTROL"},
      {"plna.service.gpiod/v1\nstatus", "plna.permission.GPIO_CONTROL"},
      {"plna.service.gpiod/v1\nlist_pins", "plna.permission.GPIO_CONTROL"},
      {"plna.service.gpiod/v1\nset_pin", "plna.permission.GPIO_CONTROL"},
      {"plna.service.gpiod/v1\nget_pin", "plna.permission.GPIO_CONTROL"},
      {"plna.service.gpiod/v1\ngpio.write", "plna.permission.GPIO_CONTROL"},
      {"plna.service.gpiod/v1\ninvoke", "plna.permission.GPIO_CONTROL"},
      {"plna.service.usbd/v1\nstatus", "plna.permission.USB_PERIPHERAL"},
      {"plna.service.usbd/v1\nlist_devices", "plna.permission.USB_PERIPHERAL"},
      {"plna.service.usbd/v1\nread_scale", "plna.permission.USB_PERIPHERAL"},
      {"plna.service.powerd/v1\nstatus", "plna.permission.POWER_READ"},
      {"plna.service.powerd/v1\nbattery", "plna.permission.POWER_READ"},
      {"plna.service.powerd/v1\nset_saver", "plna.permission.POWER_HINT"},
      {"plna.service.locd/v1\nstatus", "plna.permission.LOCATION"},
      {"plna.service.locd/v1\nfix", "plna.permission.LOCATION"},
      {"plna.service.audiod/v1\nstatus", "plna.permission.AUDIO_PLAY"},
      {"plna.service.audiod/v1\nplay_tone", "plna.permission.AUDIO_PLAY"},
      {"plna.service.audiod/v1\nset_volume", "plna.permission.AUDIO_PLAY"},
      {"plna.service.audiod/v1\nplay_pcm", "plna.permission.AUDIO_PLAY"},
      {"plna.service.audiod/v1\ncapture_start", "plna.permission.VOICE_RAW"},
      {"plna.service.audiod/v1\ncapture_stop", "plna.permission.VOICE_RAW"},
      {"plna.service.inputd/v1\nstatus", "plna.permission.DATA_READ"},
      {"plna.service.inputd/v1\nget_calib", "plna.permission.DATA_READ"},
      {"plna.service.inputd/v1\nlist_nodes", "plna.permission.DATA_READ"},
      {"plna.service.updated/v1\nstatus", "plna.permission.SYSTEM_UPDATE"},
      {"plna.service.updated/v1\ninspect_payload", "plna.permission.SYSTEM_UPDATE"},
      {"plna.service.updated/v1\nstage", "plna.permission.SYSTEM_UPDATE"},
      {"plna.service.updated/v1\nabort", "plna.permission.SYSTEM_UPDATE"},
      // ADR-013 PLNA Store (plna-stored). Deny-by-default for unlisted methods.
      {"plna.service.stored/v1\nstatus", "plna.permission.STORE_READ"},
      {"plna.service.stored/v1\ncatalog_list", "plna.permission.STORE_READ"},
      {"plna.service.stored/v1\nfetch_hub", "plna.permission.STORE_READ"},
      {"plna.service.stored/v1\nverify_local", "plna.permission.STORE_READ"},
      {"plna.service.stored/v1\ningest_local", "plna.permission.STORE_WRITE"},
      {"plna.service.stored/v1\npublish", "plna.permission.STORE_WRITE"},
      {"plna.service.stored/v1\nsync_remote", "plna.permission.STORE_WRITE"},
      {"plna.service.stored/v1\ninstall", "plna.permission.STORE_WRITE"},
      // ADR-011 enroll mint via securityd (apps never open site-hub.seed).
      {"plna.service.securityd/v1\nstatus", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.mint_status", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.mint", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.revoke", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.revoke_list", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.bump_site_epoch", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.site_epoch", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.rotate_hub_keys", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.rooms_list", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.room_upsert", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.room_delete", "plna.permission.ENROLL_MINT"},
      {"plna.service.securityd/v1\nenroll.consume", "plna.permission.ENROLL_CONSUME"},
      {"plna.service.securityd/v1\nenroll.register_device", "plna.permission.ENROLL_CONSUME"},
  };
  const std::string key = std::string(service) + "\n" + std::string(method);
  const auto it = kMap.find(key);
  if (it == kMap.end())
    return std::nullopt;
  return it->second;
}

std::string MintBackendGateway(std::string_view id,
                               std::string_view package,
                               std::string_view method,
                               std::string_view secret) {
  std::string material;
  material.reserve(id.size() + package.size() + method.size() + 16);
  material.append("plna-gw|");
  material.append(id);
  material.push_back('|');
  material.append(package);
  material.push_back('|');
  material.append(method);
  return HmacHex(material, secret);
}

bool VerifyBackendGateway(std::string_view id,
                          std::string_view package,
                          std::string_view method,
                          std::string_view gateway,
                          std::string_view secret) {
  if (gateway.empty())
    return false;
  const auto expect = MintBackendGateway(id, package, method, secret);
  return plna::crypto::SecureEqual(expect, gateway);
}

}  // namespace plna::ipc
