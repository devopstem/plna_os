#include "plna/catalog/enroll_mint.hpp"

#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <fstream>
#include <mutex>
#include <regex>
#include <span>

#include "plna/crypto/base64.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/tpm.hpp"

namespace plna::catalog {
namespace fs = std::filesystem;

namespace {

std::mutex g_nonce_mu;

const std::regex kNonceRe("^[a-f0-9]{32,64}$");
const std::regex kPubHexRe("^[a-f0-9]{64}$");
const std::regex kScopeRe("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$");
const std::regex kRolePathRe("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$");

bool PathUnderRoot(const fs::path& root, const fs::path& cand) {
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(root, ec);
  if (ec || root_c.empty()) return false;
  const fs::path cand_c = fs::weakly_canonical(cand, ec);
  if (ec || cand_c.empty()) return false;
  auto rs = root_c.lexically_normal().string();
  const auto cs = cand_c.lexically_normal().string();
  if (cs == rs) return true;
  if (!rs.empty() && rs.back() != '/') rs.push_back('/');
  return cs.rfind(rs, 0) == 0;
}

bool JoinUnder(const fs::path& root, const fs::path& rel, fs::path* out) {
  if (!out || rel.empty() || rel.is_absolute()) return false;
  const auto s = rel.generic_string();
  if (s.find("..") != std::string::npos) return false;
  const fs::path cand = root / rel;
  if (!PathUnderRoot(root, cand)) return false;
  *out = cand;
  return true;
}

bool ReadSeed32(const fs::path& seed_path, std::vector<uint8_t>* out) {
  if (!out) return false;
  const int fd =
      ::open(seed_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 32 ||
      (st.st_mode & 077) != 0) {
    ::close(fd);
    return false;
  }
  out->assign(32, 0);
  const ssize_t n = ::read(fd, out->data(), 32);
  ::close(fd);
  return n == 32;
}

std::string RandomNonceHex() {
  std::vector<uint8_t> raw(16);
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  const ssize_t n = ::read(fd, raw.data(), raw.size());
  ::close(fd);
  if (n != static_cast<ssize_t>(raw.size())) return {};
  return plna::crypto::ToHex(raw);
}

nlohmann::json LoadJsonFile(const fs::path& path) {
  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) return nlohmann::json::object();
  std::ifstream in(path);
  if (!in) return nlohmann::json::object();
  try {
    auto j = nlohmann::json::parse(in);
    if (!j.is_object()) return nlohmann::json::object();
    return j;
  } catch (...) {
    return nlohmann::json::object();
  }
}

void ScrubSeed(std::vector<uint8_t>* seed) {
  if (!seed || seed->empty()) return;
  explicit_bzero(seed->data(), seed->size());
  seed->clear();
  seed->shrink_to_fit();
}

bool WriteJson0600(const fs::path& path, const nlohmann::json& j) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  const auto tmp = path.string() + ".tmp";
  {
    std::ofstream o(tmp, std::ios::trunc);
    if (!o) return false;
    o << j.dump(2) << "\n";
    if (!o) return false;
  }
  if (::chmod(tmp.c_str(), 0600) != 0) {
    fs::remove(tmp, ec);
    return false;
  }
  fs::rename(tmp, path, ec);
  return !ec;
}

bool ScopeOk(std::string_view s) {
  return std::regex_match(std::string(s), kScopeRe);
}

}

bool EnrollNonceFormatOk(std::string_view nonce_hex) {
  if (nonce_hex.size() < static_cast<size_t>(kEnrollNonceHexMin) ||
      nonce_hex.size() > static_cast<size_t>(kEnrollNonceHexMax)) {
    return false;
  }
  return std::regex_match(std::string(nonce_hex), kNonceRe);
}

EnrollValidation RequireHubMintNonce(const nlohmann::json& profile) {
  EnrollValidation v;
  if (!profile.is_object()) {
    v.error = "enroll must be object";
    return v;
  }
  const auto role = profile.value("device_role", "");
  if (role == "site.hub") {
    v.ok = true;
    return v;
  }
  if (!profile.contains("nonce") || !profile["nonce"].is_string()) {
    v.error = "nonce required for hub-minted enroll";
    return v;
  }
  const auto nonce = profile["nonce"].get<std::string>();
  if (!EnrollNonceFormatOk(nonce)) {
    v.error = "nonce format invalid";
    return v;
  }
  v.ok = true;
  return v;
}

EnrollMintResult MintEnrollProfile(const fs::path& sysroot,
                                   const EnrollMintRequest& req,
                                   std::int64_t now_unix) {
  EnrollMintResult r;
  if (sysroot.empty() || now_unix < 1) {
    r.error = "DENIED: mint args";
    return r;
  }
  if (!DeviceRoleKnown(req.device_role) || req.device_role == "site.hub") {
    r.error = "DENIED: device_role";
    return r;
  }
  if (!std::regex_match(req.device_role, kRolePathRe) || !ScopeOk(req.scope) ||
      req.site_id.empty() || req.site_id.size() > 128 ||
      req.room_name.size() > 256) {
    r.error = "DENIED: mint fields";
    return r;
  }
  if (req.site_id.find("..") != std::string::npos ||
      req.scope.find('/') != std::string::npos) {
    r.error = "DENIED: mint fields";
    return r;
  }
  std::int64_t ttl = req.ttl_sec;
  if (ttl <= 0) ttl = kEnrollMintTtlDefaultSec;
  if (ttl > kEnrollMintTtlMaxSec) {
    r.error = "DENIED: ttl_sec exceeds max";
    return r;
  }

  std::vector<uint8_t> seed;
  {
    std::string uerr;
    if (plna::harden::TpmUnseal(sysroot.string(), "site-hub", seed, uerr) &&
        seed.size() == 32) {
      // Prefer sealed material when present.
    } else {
      ScrubSeed(&seed);
      fs::path seed_path;
      if (!JoinUnder(sysroot,
                     fs::path("data") / "hub" / "keys" / "site-hub.seed",
                     &seed_path) ||
          !ReadSeed32(seed_path, &seed)) {
        r.error = "DENIED: site-hub.seed";
        return r;
      }
    }
  }

  const auto nonce = RandomNonceHex();
  if (!EnrollNonceFormatOk(nonce)) {
    ScrubSeed(&seed);
    r.error = "DENIED: nonce entropy";
    return r;
  }
  const std::int64_t exp = now_unix + ttl;
  auto draft = MakeEnrollDraft(req.device_role, req.site_id, req.scope,
                               req.room_name, exp);
  draft["nonce"] = nonce;
  if (!req.hub_id.empty() && !req.hub_ipv4.empty() && req.hub_port > 0 &&
      req.hub_port <= 65535) {
    draft["hub"] = nlohmann::json{{"id", req.hub_id},
                                  {"ipv4", req.hub_ipv4},
                                  {"port", req.hub_port},
                                  {"tls", req.hub_tls}};
  }
  if (!SignEnrollProfile(draft, seed)) {
    ScrubSeed(&seed);
    r.error = "DENIED: sign failed";
    return r;
  }
  ScrubSeed(&seed);
  const auto nv = RequireHubMintNonce(draft);
  if (!nv.ok) {
    r.error = "DENIED: " + nv.error;
    return r;
  }
  const auto vv = ValidateEnrollProfile(draft);
  if (!vv.ok) {
    r.error = "DENIED: " + vv.error;
    return r;
  }

  fs::path enrolls;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "enrolls", &enrolls)) {
    r.error = "DENIED: enrolls path";
    return r;
  }
  std::error_code ec;
  fs::create_directories(enrolls, ec);
  const std::string leaf = req.scope + "-" + req.device_role + ".json";
  if (leaf.find("..") != std::string::npos || leaf.find('/') != std::string::npos) {
    r.error = "DENIED: enroll leaf";
    return r;
  }
  fs::path out_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "enrolls" / leaf,
                 &out_path)) {
    r.error = "DENIED: out path";
    return r;
  }
  if (!WriteJson0600(out_path, draft)) {
    r.error = "DENIED: write enroll";
    return r;
  }

  {
    std::lock_guard lock(g_nonce_mu);
    fs::path store;
    if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll_nonces.json",
                   &store)) {
      r.error = "DENIED: nonce store path";
      return r;
    }
    auto store_j = LoadJsonFile(store);
    if (!store_j.contains("pending") || !store_j["pending"].is_object()) {
      store_j["pending"] = nlohmann::json::object();
    }
    if (!store_j.contains("consumed") || !store_j["consumed"].is_object()) {
      store_j["consumed"] = nlohmann::json::object();
    }
    store_j["pending"][nonce] = nlohmann::json{{"exp", exp},
                                               {"scope", req.scope},
                                               {"role", req.device_role},
                                               {"minted_at", now_unix}};
    if (!WriteJson0600(store, store_j)) {
      r.error = "DENIED: persist nonce";
      return r;
    }
  }

  r.ok = true;
  r.path = (fs::path("data") / "hub" / "enrolls" / leaf).generic_string();
  r.profile = std::move(draft);
  return r;
}

EnrollConsumeResult ConsumeEnrollNonce(const fs::path& sysroot,
                                       const EnrollConsumeRequest& req,
                                       std::int64_t now_unix) {
  EnrollConsumeResult r;
  if (!EnrollNonceFormatOk(req.nonce)) {
    r.error = "DENIED: nonce";
    return r;
  }
  if (!req.device_pub_hex.empty() &&
      !std::regex_match(req.device_pub_hex, kPubHexRe)) {
    r.error = "DENIED: device_pub";
    return r;
  }
  if (!req.scope.empty() && !ScopeOk(req.scope)) {
    r.error = "DENIED: scope";
    return r;
  }

  std::lock_guard lock(g_nonce_mu);
  fs::path store;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll_nonces.json",
                 &store)) {
    r.error = "DENIED: nonce store";
    return r;
  }
  auto store_j = LoadJsonFile(store);
  if (!store_j.contains("pending") || !store_j["pending"].is_object()) {
    store_j["pending"] = nlohmann::json::object();
  }
  if (!store_j.contains("consumed") || !store_j["consumed"].is_object()) {
    store_j["consumed"] = nlohmann::json::object();
  }

  const auto& consumed = store_j["consumed"];
  if (consumed.contains(req.nonce)) {
    const auto& entry = consumed[req.nonce];
    const auto bound_pub = entry.value("device_pub", "");
    if (!req.device_pub_hex.empty() && !bound_pub.empty() &&
        plna::crypto::SecureEqual(bound_pub, req.device_pub_hex)) {
      r.ok = true;
      r.already = true;
      return r;
    }
    r.error = "DENIED: nonce already consumed";
    return r;
  }

  if (!store_j["pending"].contains(req.nonce)) {
    r.error = "DENIED: nonce unknown";
    return r;
  }
  const auto pend = store_j["pending"][req.nonce];
  const auto exp = pend.value("exp", static_cast<std::int64_t>(0));
  if (exp <= now_unix) {
    store_j["pending"].erase(req.nonce);
    (void)WriteJson0600(store, store_j);
    r.error = "DENIED: nonce expired";
    return r;
  }
  if (!req.scope.empty()) {
    const auto expect_scope = pend.value("scope", "");
    if (!expect_scope.empty() &&
        !plna::crypto::SecureEqual(expect_scope, req.scope)) {
      r.error = "DENIED: scope mismatch";
      return r;
    }
  }

  // TOFU binding check BEFORE burning nonce (fail closed, no orphan consume).
  nlohmann::json bj = nlohmann::json::object();
  fs::path binds;
  const bool do_bind = !req.device_pub_hex.empty() && !req.scope.empty();
  if (do_bind) {
    if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json",
                   &binds)) {
      r.error = "DENIED: bindings path";
      return r;
    }
    bj = LoadJsonFile(binds);
    if (!bj.contains("by_scope") || !bj["by_scope"].is_object()) {
      bj["by_scope"] = nlohmann::json::object();
    }
    const auto existing = bj["by_scope"].value(req.scope, nlohmann::json::object());
    if (existing.is_object() && existing.contains("device_pub")) {
      const auto prev = existing.value("device_pub", "");
      if (!prev.empty() &&
          !plna::crypto::SecureEqual(prev, req.device_pub_hex)) {
        r.error = "DENIED: device binding mismatch";
        return r;
      }
    }
    bj["by_scope"][req.scope] = nlohmann::json{{"device_pub", req.device_pub_hex},
                                               {"nonce", req.nonce},
                                               {"bound_at", now_unix}};
  }

  store_j["pending"].erase(req.nonce);
  store_j["consumed"][req.nonce] = nlohmann::json{
      {"consumed_at", now_unix},
      {"scope", req.scope.empty() ? pend.value("scope", "") : req.scope},
      {"device_pub", req.device_pub_hex}};
  if (store_j["consumed"].size() > 4096) {
    std::string oldest_k;
    std::int64_t oldest_t = now_unix + 1;
    for (auto it = store_j["consumed"].begin(); it != store_j["consumed"].end();
         ++it) {
      const auto t = it.value().value("consumed_at", static_cast<std::int64_t>(0));
      if (oldest_k.empty() || t < oldest_t) {
        oldest_t = t;
        oldest_k = it.key();
      }
    }
    if (!oldest_k.empty()) store_j["consumed"].erase(oldest_k);
  }
  if (do_bind && !WriteJson0600(binds, bj)) {
    r.error = "DENIED: persist binding";
    return r;
  }
  if (!WriteJson0600(store, store_j)) {
    r.error = "DENIED: persist consume";
    return r;
  }

  r.ok = true;
  return r;
}

EnrollValidation LockEnrollNonceLocal(const fs::path& sysroot,
                                      std::string_view nonce) {
  EnrollValidation v;
  if (!EnrollNonceFormatOk(nonce)) {
    v.error = "DENIED: nonce";
    return v;
  }
  fs::path lock_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.nonce.lock",
                 &lock_path)) {
    v.error = "DENIED: lock path";
    return v;
  }
  std::error_code ec;
  fs::create_directories(lock_path.parent_path(), ec);
  if (fs::is_regular_file(lock_path, ec)) {
    std::ifstream in(lock_path);
    std::string existing;
    std::getline(in, existing);
    while (!existing.empty() &&
           (existing.back() == '\n' || existing.back() == '\r')) {
      existing.pop_back();
    }
    if (!plna::crypto::SecureEqual(existing, std::string(nonce))) {
      v.error = "DENIED: local nonce lock mismatch";
      return v;
    }
    v.ok = true;
    return v;
  }
  const auto tmp = lock_path.string() + ".tmp";
  {
    std::ofstream o(tmp, std::ios::trunc);
    if (!o) {
      v.error = "DENIED: write lock";
      return v;
    }
    o << nonce << "\n";
  }
  if (::chmod(tmp.c_str(), 0600) != 0) {
    fs::remove(tmp, ec);
    v.error = "DENIED: lock mode";
    return v;
  }
  fs::rename(tmp, lock_path, ec);
  if (ec) {
    v.error = "DENIED: lock rename";
    return v;
  }
  v.ok = true;
  return v;
}

EnrollValidation LoadDeviceBinding(const fs::path& sysroot,
                                   std::string_view scope,
                                   DeviceBinding* out) {
  EnrollValidation v;
  if (!out) {
    v.error = "out required";
    return v;
  }
  *out = DeviceBinding{};
  if (!ScopeOk(scope)) {
    v.error = "DENIED: scope";
    return v;
  }
  fs::path binds;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json",
                 &binds)) {
    v.error = "DENIED: bindings path";
    return v;
  }
  const auto bj = LoadJsonFile(binds);
  if (!bj.contains("by_scope") || !bj["by_scope"].is_object() ||
      !bj["by_scope"].contains(std::string(scope))) {
    v.ok = true;
    return v;
  }
  const auto& e = bj["by_scope"][std::string(scope)];
  out->present = true;
  out->scope = std::string(scope);
  out->device_pub_hex = e.value("device_pub", "");
  out->nonce = e.value("nonce", "");
  out->bound_at = e.value("bound_at", static_cast<std::int64_t>(0));
  v.ok = true;
  return v;
}

EnrollValidation EnforceDeviceBinding(const DeviceBinding& bind,
                                      std::string_view device_pub_hex) {
  EnrollValidation v;
  if (!bind.present) {
    v.ok = true;
    return v;
  }
  if (!std::regex_match(std::string(device_pub_hex), kPubHexRe)) {
    v.error = "DENIED: device_pub";
    return v;
  }
  if (!plna::crypto::SecureEqual(bind.device_pub_hex, std::string(device_pub_hex))) {
    v.error = "DENIED: device binding mismatch";
    return v;
  }
  v.ok = true;
  return v;
}

namespace {

bool SignRevokeDoc(nlohmann::json& doc, std::span<const uint8_t> seed) {
  return SignEnrollProfile(doc, seed);  // same canonical Ed25519 over sorted keys
}

bool LoadHubSeed(const fs::path& sysroot, std::vector<uint8_t>* seed) {
  if (!seed) return false;
  std::string uerr;
  if (plna::harden::TpmUnseal(sysroot.string(), "site-hub", *seed, uerr) &&
      seed->size() == 32) {
    return true;
  }
  ScrubSeed(seed);
  fs::path seed_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.seed",
                 &seed_path)) {
    return false;
  }
  return ReadSeed32(seed_path, seed);
}

bool LoadHubPub32(const fs::path& sysroot, std::vector<uint8_t>* pub) {
  if (!pub) return false;
  fs::path pub_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.pub",
                 &pub_path)) {
    return false;
  }
  return plna::crypto::LoadPublicKeyRaw(pub_path.string(), *pub) &&
         pub->size() == 32;
}

// Fail closed: present revoke list must verify under hub pub.
bool VerifyRevokeDoc(const fs::path& sysroot, const nlohmann::json& doc) {
  if (!doc.is_object() || doc.value("plna_revoke_format", 0) != 1) return false;
  if (!doc.contains("revoked") || !doc["revoked"].is_array()) return false;
  if (!doc.contains("sig") || !doc["sig"].is_string()) return false;
  const auto sig_b64 = doc["sig"].get<std::string>();
  if (sig_b64.empty() || sig_b64 == "UNSIGNED") return false;
  std::vector<uint8_t> hub_pub;
  if (!LoadHubPub32(sysroot, &hub_pub)) return false;
  std::vector<uint8_t> sig;
  try {
    sig = plna::crypto::Base64Decode(sig_b64);
  } catch (...) {
    return false;
  }
  if (sig.size() != 64) return false;
  const auto payload = EnrollCanonicalPayload(doc);
  return plna::crypto::VerifyEd25519(
      std::span<const uint8_t>(
          reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
      sig, hub_pub);
}

}  // namespace

nlohmann::json LoadRevokeList(const fs::path& sysroot) {
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json",
                 &path)) {
    return nlohmann::json::object();
  }
  return LoadJsonFile(path);
}

bool IsDeviceRevoked(const fs::path& sysroot, std::string_view device_pub_hex) {
  if (!std::regex_match(std::string(device_pub_hex), kPubHexRe)) return false;
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json",
                 &path)) {
    return false;
  }
  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) return false;
  const auto doc = LoadJsonFile(path);
  // Corrupt/unsigned CRL → fail closed (deny consume / treat as revoked).
  if (!VerifyRevokeDoc(sysroot, doc)) return true;
  for (const auto& e : doc["revoked"]) {
    if (!e.is_object()) continue;
    const auto pub = e.value("device_pub", "");
    if (plna::crypto::SecureEqual(pub, std::string(device_pub_hex))) return true;
  }
  return false;
}

EnrollRevokeResult RevokeDevice(const fs::path& sysroot,
                                const EnrollRevokeRequest& req,
                                std::int64_t now_unix) {
  EnrollRevokeResult r;
  if (!std::regex_match(req.device_pub_hex, kPubHexRe)) {
    r.error = "DENIED: device_pub";
    return r;
  }
  if (!req.scope.empty() && !ScopeOk(req.scope)) {
    r.error = "DENIED: scope";
    return r;
  }
  if (IsDeviceRevoked(sysroot, req.device_pub_hex)) {
    r.ok = true;
    r.already = true;
    return r;
  }

  std::vector<uint8_t> seed;
  if (!LoadHubSeed(sysroot, &seed)) {
    r.error = "DENIED: site-hub.seed";
    return r;
  }

  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json",
                 &path)) {
    ScrubSeed(&seed);
    r.error = "DENIED: revoke path";
    return r;
  }
  auto doc = LoadJsonFile(path);
  if (fs::is_regular_file(path) && !doc.empty() &&
      doc.contains("sig") && doc["sig"].is_string() &&
      doc["sig"].get<std::string>() != "UNSIGNED" &&
      !VerifyRevokeDoc(sysroot, doc)) {
    ScrubSeed(&seed);
    r.error = "DENIED: revoke list corrupt";
    return r;
  }
  if (!doc.contains("plna_revoke_format")) {
    doc["plna_revoke_format"] = 1;
  }
  if (!doc.contains("revoked") || !doc["revoked"].is_array()) {
    doc["revoked"] = nlohmann::json::array();
  }
  doc["revoked"].push_back(nlohmann::json{
      {"device_pub", req.device_pub_hex},
      {"scope", req.scope},
      {"reason", req.reason.empty() ? "operator" : req.reason},
      {"revoked_at", now_unix}});
  doc["exp"] = now_unix + 10L * 365L * 24L * 3600L;
  doc["sig"] = "UNSIGNED";
  if (!SignRevokeDoc(doc, seed)) {
    ScrubSeed(&seed);
    r.error = "DENIED: sign revoke";
    return r;
  }
  ScrubSeed(&seed);
  if (!WriteJson0600(path, doc)) {
    r.error = "DENIED: write revoke";
    return r;
  }

  // Mark binding revoked when scope known.
  if (!req.scope.empty()) {
    fs::path binds;
    if (JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json",
                  &binds)) {
      auto bj = LoadJsonFile(binds);
      if (bj.contains("by_scope") && bj["by_scope"].is_object() &&
          bj["by_scope"].contains(req.scope)) {
        bj["by_scope"][req.scope]["revoked"] = true;
        bj["by_scope"][req.scope]["revoked_at"] = now_unix;
        (void)WriteJson0600(binds, bj);
      }
    }
  }

  r.ok = true;
  return r;
}

EnrollValidation WipeIfDeviceRevoked(const fs::path& terminal_root,
                                     const fs::path& hub_root,
                                     std::int64_t now_unix) {
  (void)now_unix;
  EnrollValidation v;
  fs::path pub_path;
  if (!JoinUnder(terminal_root, fs::path("data") / "system" / "device.pub",
                 &pub_path)) {
    v.ok = true;  // no local device key yet
    return v;
  }
  std::error_code ec;
  if (!fs::is_regular_file(pub_path, ec)) {
    v.ok = true;
    return v;
  }
  fs::path crl_path;
  if (JoinUnder(hub_root, fs::path("data") / "hub" / "device_revoke.json",
                &crl_path) &&
      fs::is_regular_file(crl_path, ec)) {
    const auto doc = LoadJsonFile(crl_path);
    if (!VerifyRevokeDoc(hub_root, doc)) {
      v.error = "DENIED: revoke list";
      return v;
    }
  }
  std::ifstream in(pub_path, std::ios::binary);
  std::vector<uint8_t> pub(32);
  in.read(reinterpret_cast<char*>(pub.data()), 32);
  if (!in || in.gcount() != 32) {
    v.error = "DENIED: device.pub";
    return v;
  }
  const auto hex = plna::crypto::ToHex(pub);
  if (!IsDeviceRevoked(hub_root, hex)) {
    v.ok = true;
    return v;
  }
  // Wipe enroll cell to blank (fail closed stolen device).
  for (const char* leaf :
       {"enroll.json", "enroll.hub.pub", "device_role", "device.seed",
        "device.pub", "enroll.nonce.lock", "kiosk.json"}) {
    fs::path p;
    if (JoinUnder(terminal_root, fs::path("data") / "system" / leaf, &p)) {
      fs::remove(p, ec);
    }
  }
  v.ok = false;
  v.error = "REVOKED: device wiped to blank";
  return v;
}

}  // namespace plna::catalog
