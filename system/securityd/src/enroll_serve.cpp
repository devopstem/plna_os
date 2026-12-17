#include "enroll_serve.hpp"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <strings.h>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll_mint.hpp"
#include "plna/harden/tpm.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace plna::securityd {
namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) {
  g_stop = 1;
}

std::int64_t NowUnix() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

plna::ipc::Response HandleEnroll(const fs::path& root, const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status" || req.method == "enroll.mint_status") {
      const auto tpm = plna::harden::ProbeTpm(root.string());
      resp.ok = true;
      resp.body = {{"service", "securityd"},
                   {"version", 1},
                   {"trust_level", plna::harden::TrustLevelName(tpm.trust_level)},
                   {"tpm_mode", plna::harden::TpmModeName(tpm.mode)},
                   {"hardware_seal", tpm.hardware_seal},
                   {"methods",
                    {"status",
                     "enroll.mint",
                     "enroll.consume",
                     "enroll.mint_status",
                     "enroll.register_device",
                     "enroll.revoke",
                     "enroll.revoke_list",
                     "enroll.bump_site_epoch",
                     "enroll.site_epoch",
                     "enroll.rotate_hub_keys",
                     "enroll.rooms_list",
                     "enroll.room_upsert",
                     "enroll.room_delete"}}};
      return resp;
    }
    if (req.method == "enroll.mint") {
      plna::catalog::EnrollMintRequest m;
      m.device_role = req.body.value("role", "");
      if (m.device_role.empty())
        m.device_role = req.body.value("device_role", "");
      m.site_id = req.body.value("site", "");
      if (m.site_id.empty())
        m.site_id = req.body.value("site_id", "");
      m.scope = req.body.value("scope", "");
      m.room_name = req.body.value("name", "");
      if (m.room_name.empty())
        m.room_name = req.body.value("room_name", "");
      m.ttl_sec = req.body.value("ttl_sec", plna::catalog::kEnrollMintTtlDefaultSec);
      m.hub_id = req.body.value("hub_id", "");
      m.hub_ipv4 = req.body.value("hub_ipv4", "");
      m.hub_port = req.body.value("hub_port", 8743);
      m.hub_tls = req.body.value("hub_tls", true);
      m.hub_tls_pin_sha256 = req.body.value("tls_pin_sha256", "");
      if (m.hub_tls_pin_sha256.empty())
        m.hub_tls_pin_sha256 = req.body.value("hub_tls_pin_sha256", "");
      // Wall clock is server-side only — never trust client `now` (TTL/nonce).
      const auto now = NowUnix();
      const auto out = plna::catalog::MintEnrollProfile(root, m, now);
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"path", out.path},
                   {"profile", out.profile},
                   {"exp", out.profile.value("exp", 0)},
                   {"nonce", out.profile.value("nonce", "")}};
      return resp;
    }
    if (req.method == "enroll.consume" || req.method == "enroll.register_device") {
      plna::catalog::EnrollConsumeRequest c;
      c.nonce = req.body.value("nonce", "");
      c.device_pub_hex = req.body.value("device_pub", "");
      if (c.device_pub_hex.empty()) {
        c.device_pub_hex = req.body.value("device_pub_hex", "");
      }
      c.scope = req.body.value("scope", "");
      if (!c.device_pub_hex.empty() && plna::catalog::IsDeviceRevoked(root, c.device_pub_hex)) {
        resp.ok = false;
        resp.error = "DENIED: device revoked";
        return resp;
      }
      const auto now = NowUnix();
      const auto out = plna::catalog::ConsumeEnrollNonce(root, c, now);
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"consumed", true}, {"already", out.already}};
      return resp;
    }
    if (req.method == "enroll.revoke") {
      plna::catalog::EnrollRevokeRequest rr;
      rr.device_pub_hex = req.body.value("device_pub", "");
      if (rr.device_pub_hex.empty()) {
        rr.device_pub_hex = req.body.value("device_pub_hex", "");
      }
      rr.scope = req.body.value("scope", "");
      rr.reason = req.body.value("reason", "operator");
      const auto now = NowUnix();
      const auto out = plna::catalog::RevokeDevice(root, rr, now);
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"revoked", true}, {"already", out.already}};
      return resp;
    }
    if (req.method == "enroll.revoke_list") {
      resp.ok = true;
      resp.body = {{"revoke", plna::catalog::LoadRevokeList(root)}};
      return resp;
    }
    if (req.method == "enroll.site_epoch") {
      const auto ep = plna::catalog::LoadHubSiteEnrollEpoch(root);
      if (ep < 0) {
        resp.ok = false;
        resp.error = "DENIED: site_enroll_epoch corrupt";
        return resp;
      }
      resp.ok = true;
      resp.body = {{"epoch", ep}};
      return resp;
    }
    if (req.method == "enroll.bump_site_epoch") {
      // Wall clock server-side only — never trust client `now`.
      const auto out = plna::catalog::BumpHubSiteEnrollEpoch(root, NowUnix());
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"epoch", out.epoch}, {"bumped", true}};
      return resp;
    }
    if (req.method == "enroll.rooms_list") {
      const auto out = plna::catalog::ListHubRooms(root);
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      nlohmann::json arr = nlohmann::json::array();
      for (const auto& room : out.rooms) {
        arr.push_back({{"scope", room.scope},
                       {"room_name", room.room_name},
                       {"device_role", room.device_role},
                       {"updated_at", room.updated_at}});
      }
      resp.ok = true;
      resp.body = {{"rooms", arr}};
      return resp;
    }
    if (req.method == "enroll.room_upsert") {
      const auto scope = req.body.value("scope", "");
      const auto name = req.body.value("name", "");
      const auto room_name = name.empty() ? req.body.value("room_name", "") : name;
      auto role = req.body.value("role", "");
      if (role.empty())
        role = req.body.value("device_role", "");
      const auto out =
          plna::catalog::UpsertHubRoom(root, scope, room_name, role, NowUnix());
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"upserted", true}, {"scope", scope}};
      return resp;
    }
    if (req.method == "enroll.room_delete") {
      const auto scope = req.body.value("scope", "");
      const auto out = plna::catalog::DeleteHubRoom(root, scope);
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"deleted", true}, {"scope", scope}};
      return resp;
    }
    if (req.method == "enroll.rotate_hub_keys") {
      // Recovery-gated site-hub key retirement (lost-Hub Step 2). Never returns seed.
      std::vector<std::string> shares;
      if (req.body.contains("shares") && req.body["shares"].is_array()) {
        for (const auto& s : req.body["shares"]) {
          if (!s.is_string()) {
            resp.ok = false;
            resp.error = "DENIED: shares";
            return resp;
          }
          shares.push_back(s.get<std::string>());
        }
      }
      const auto out = plna::catalog::RotateHubSiteKeys(root, shares, NowUnix());
      for (auto& s : shares) {
        if (!s.empty()) {
          explicit_bzero(s.data(), s.size());
          s.clear();
        }
      }
      if (!out.ok) {
        resp.ok = false;
        resp.error = out.error;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"rotated", true},
                   {"epoch", out.epoch},
                   {"new_hub_pub", out.new_hub_pub_hex}};
      return resp;
    }
    resp.ok = false;
    resp.error = "unknown method";
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

}  // namespace

int CmdEnrollServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
  }
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "securityd.sock").string();
  if (const int den = plna::ipc::RefuseScaffoldIpcSecret("securityd"))
    return den;

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0)
    return 1;
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "securityd: listening on " << sock << " (enroll mint/consume)\n";
  plna::ipc::DrainAuthorizedBroker(
      lfd, &g_stop, [&root](const auto& req) { return HandleEnroll(root, req); });
  plna::ipc::CloseFd(lfd);
  fs::remove(sock);
  return 0;
}

}  // namespace plna::securityd
