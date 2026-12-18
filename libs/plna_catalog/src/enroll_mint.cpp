#include "plna/catalog/enroll_mint.hpp"

#include <algorithm>
#include <cctype>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <regex>
#include <span>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "plna/crypto/base64.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/hub_tls.hpp"
#include "plna/harden/owner_pin.hpp"
#include "plna/harden/path_jail.hpp"
#include "plna/harden/tpm.hpp"

namespace plna::catalog {
namespace fs = std::filesystem;

namespace {

std::mutex g_nonce_mu;

const std::regex kNonceRe("^[a-f0-9]{32,64}$");
const std::regex kPubHexRe("^[a-f0-9]{64}$");
const std::regex kScopeRe("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$");
const std::regex kRolePathRe("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$");

using plna::harden::JoinUnder;
using plna::harden::ReadFileUnderNoFollow;
using plna::harden::WriteJsonAtomic0600;

bool ReadSeed32(const fs::path& seed_path, std::vector<uint8_t>* out) {
  if (!out)
    return false;
  const int fd = ::open(seed_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  struct stat st{};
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
  if (fd < 0)
    return {};
  const ssize_t n = ::read(fd, raw.data(), raw.size());
  ::close(fd);
  if (n != static_cast<ssize_t>(raw.size()))
    return {};
  return plna::crypto::ToHex(raw);
}

nlohmann::json LoadJsonFile(const fs::path& path) {
  std::error_code ec;
  if (!fs::is_regular_file(path, ec))
    return nlohmann::json::object();
  std::ifstream in(path);
  if (!in)
    return nlohmann::json::object();
  try {
    auto j = nlohmann::json::parse(in);
    if (!j.is_object())
      return nlohmann::json::object();
    return j;
  } catch (...) {
    return nlohmann::json::object();
  }
}

void ScrubSeed(std::vector<uint8_t>* seed) {
  if (!seed || seed->empty())
    return;
  explicit_bzero(seed->data(), seed->size());
  seed->clear();
  seed->shrink_to_fit();
}

void EnsureNonceBuckets(nlohmann::json& store_j) {
  if (!store_j.contains("pending") || !store_j["pending"].is_object()) {
    store_j["pending"] = nlohmann::json::object();
  }
  if (!store_j.contains("consumed") || !store_j["consumed"].is_object()) {
    store_j["consumed"] = nlohmann::json::object();
  }
}

bool ScopeOk(std::string_view s) {
  return std::regex_match(std::string(s), kScopeRe);
}

bool LoadHubSeed(const fs::path& sysroot, std::vector<uint8_t>* seed) {
  if (!seed)
    return false;
  std::string uerr;
  if (plna::harden::TpmUnseal(sysroot.string(), "site-hub", *seed, uerr) && seed->size() == 32) {
    return true;
  }
  ScrubSeed(seed);
  // HW-ROOT: sealed material only — never fall back to disk plaintext.
  const auto st = plna::harden::ProbeTpm(sysroot.string());
  if (st.hardware_seal)
    return false;
  fs::path seed_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.seed", &seed_path)) {
    return false;
  }
  return ReadSeed32(seed_path, seed);
}

// Overwrite + unlink plaintext site-hub.seed after a successful HW TPM seal.
// Fail closed if the file exists but cannot be opened for overwrite (no unlink-without-zero).
bool ShredHubSeedPlaintext(const fs::path& sysroot) {
  fs::path seed_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.seed", &seed_path))
    return false;
  std::error_code ec;
  if (!fs::is_regular_file(seed_path, ec) || ec)
    return true;  // already absent
  const int fd = ::open(seed_path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  std::vector<uint8_t> zeros(32, 0);
  const ssize_t n = ::write(fd, zeros.data(), zeros.size());
  (void)::fsync(fd);
  ::close(fd);
  if (n != 32)
    return false;
  fs::remove(seed_path, ec);
  return !fs::exists(seed_path);
}

}  // namespace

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
      req.site_id.empty() || req.site_id.size() > 128 || req.room_name.size() > 256) {
    r.error = "DENIED: mint fields";
    return r;
  }
  if (req.site_id.find("..") != std::string::npos || req.scope.find('/') != std::string::npos) {
    r.error = "DENIED: mint fields";
    return r;
  }
  std::int64_t ttl = req.ttl_sec;
  if (ttl <= 0)
    ttl = kEnrollMintTtlDefaultSec;
  if (ttl > kEnrollMintTtlMaxSec) {
    r.error = "DENIED: ttl_sec exceeds max";
    return r;
  }

  std::vector<uint8_t> seed;
  if (!LoadHubSeed(sysroot, &seed)) {
    r.error = "DENIED: site-hub.seed";
    return r;
  }
  // Lost-Hub Step 2 readiness: mint embeds hub_recovery_pub for terminal enroll.recovery.pub.
  std::vector<uint8_t> recovery_pub;
  if (!plna::harden::LoadRecoveryAttestPub(sysroot.string(), &recovery_pub) ||
      recovery_pub.size() != 32) {
    ScrubSeed(&seed);
    r.error = "DENIED: recovery.pub";
    return r;
  }

  const auto nonce = RandomNonceHex();
  if (!EnrollNonceFormatOk(nonce)) {
    ScrubSeed(&seed);
    r.error = "DENIED: nonce entropy";
    return r;
  }
  std::string tls_pin = req.hub_tls_pin_sha256;
  if (tls_pin.empty()) {
    fs::path pin_path;
    if (JoinUnder(sysroot, fs::path("data") / "system" / "hub.tls.pin", &pin_path)) {
      const int pfd = ::open(pin_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      if (pfd >= 0) {
        char buf[72];
        const ssize_t n = ::read(pfd, buf, sizeof(buf) - 1);
        ::close(pfd);
        if (n == 64) {
          tls_pin.assign(buf, 64);
          for (char& c : tls_pin) {
            if (c >= 'A' && c <= 'F')
              c = static_cast<char>(c - 'A' + 'a');
          }
        }
      }
    }
  }
  if (tls_pin.empty()) {
    fs::path store;
    if (JoinUnder(sysroot, fs::path("data") / "hub-store", &store)) {
      std::string terr;
      (void)plna::harden::HubTlsPinSha256Hex(store, &tls_pin, &terr);
    }
  }
  if (!tls_pin.empty()) {
    if (tls_pin.size() != 64) {
      ScrubSeed(&seed);
      r.error = "DENIED: hub tls_pin_sha256";
      return r;
    }
    for (unsigned char c : tls_pin) {
      const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
      if (!ok) {
        ScrubSeed(&seed);
        r.error = "DENIED: hub tls_pin_sha256";
        return r;
      }
    }
  }
  const std::int64_t site_epoch = EnsureHubSiteEnrollEpoch(sysroot, now_unix);
  if (site_epoch < 1) {
    ScrubSeed(&seed);
    r.error = "DENIED: site_enroll_epoch";
    return r;
  }

  const std::int64_t exp = now_unix + ttl;
  auto draft = MakeEnrollDraft(req.device_role, req.site_id, req.scope, req.room_name, exp);
  draft["nonce"] = nonce;
  draft["site_enroll_epoch"] = site_epoch;
  draft["hub_recovery_pub"] = plna::crypto::ToHex(recovery_pub);
  if (!req.hub_id.empty() && !req.hub_ipv4.empty() && req.hub_port > 0 && req.hub_port <= 65535) {
    nlohmann::json hub{
        {"id", req.hub_id}, {"ipv4", req.hub_ipv4}, {"port", req.hub_port}, {"tls", req.hub_tls}};
    if (!tls_pin.empty())
      hub["tls_pin_sha256"] = tls_pin;
    draft["hub"] = std::move(hub);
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
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "enrolls" / leaf, &out_path)) {
    r.error = "DENIED: out path";
    return r;
  }
  if (!WriteJsonAtomic0600(out_path, draft)) {
    r.error = "DENIED: write enroll";
    return r;
  }

  {
    std::lock_guard lock(g_nonce_mu);
    fs::path store;
    if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll_nonces.json", &store)) {
      r.error = "DENIED: nonce store path";
      return r;
    }
    auto store_j = LoadJsonFile(store);
    EnsureNonceBuckets(store_j);
    store_j["pending"][nonce] = nlohmann::json{
        {"exp", exp}, {"scope", req.scope}, {"role", req.device_role}, {"minted_at", now_unix}};
    if (!WriteJsonAtomic0600(store, store_j)) {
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
  if (!req.device_pub_hex.empty() && !std::regex_match(req.device_pub_hex, kPubHexRe)) {
    r.error = "DENIED: device_pub";
    return r;
  }
  if (!req.scope.empty() && !ScopeOk(req.scope)) {
    r.error = "DENIED: scope";
    return r;
  }

  std::lock_guard lock(g_nonce_mu);
  fs::path store;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll_nonces.json", &store)) {
    r.error = "DENIED: nonce store";
    return r;
  }
  auto store_j = LoadJsonFile(store);
  EnsureNonceBuckets(store_j);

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
    (void)WriteJsonAtomic0600(store, store_j);
    r.error = "DENIED: nonce expired";
    return r;
  }
  if (!req.scope.empty()) {
    const auto expect_scope = pend.value("scope", "");
    if (!expect_scope.empty() && !plna::crypto::SecureEqual(expect_scope, req.scope)) {
      r.error = "DENIED: scope mismatch";
      return r;
    }
  }

  // TOFU binding check BEFORE burning nonce (fail closed, no orphan consume).
  nlohmann::json bj = nlohmann::json::object();
  fs::path binds;
  const bool do_bind = !req.device_pub_hex.empty() && !req.scope.empty();
  if (do_bind) {
    if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json", &binds)) {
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
      if (!prev.empty() && !plna::crypto::SecureEqual(prev, req.device_pub_hex)) {
        r.error = "DENIED: device binding mismatch";
        return r;
      }
    }
    bj["by_scope"][req.scope] = nlohmann::json{
        {"device_pub", req.device_pub_hex}, {"nonce", req.nonce}, {"bound_at", now_unix}};
  }

  store_j["pending"].erase(req.nonce);
  store_j["consumed"][req.nonce] =
      nlohmann::json{{"consumed_at", now_unix},
                     {"scope", req.scope.empty() ? pend.value("scope", "") : req.scope},
                     {"device_pub", req.device_pub_hex}};
  if (store_j["consumed"].size() > 4096) {
    std::string oldest_k;
    std::int64_t oldest_t = now_unix + 1;
    for (auto it = store_j["consumed"].begin(); it != store_j["consumed"].end(); ++it) {
      const auto t = it.value().value("consumed_at", static_cast<std::int64_t>(0));
      if (oldest_k.empty() || t < oldest_t) {
        oldest_t = t;
        oldest_k = it.key();
      }
    }
    if (!oldest_k.empty())
      store_j["consumed"].erase(oldest_k);
  }
  if (do_bind && !WriteJsonAtomic0600(binds, bj)) {
    r.error = "DENIED: persist binding";
    return r;
  }
  if (!WriteJsonAtomic0600(store, store_j)) {
    r.error = "DENIED: persist consume";
    return r;
  }

  r.ok = true;
  return r;
}

EnrollValidation LockEnrollNonceLocal(const fs::path& sysroot, std::string_view nonce) {
  EnrollValidation v;
  if (!EnrollNonceFormatOk(nonce)) {
    v.error = "DENIED: nonce";
    return v;
  }
  fs::path lock_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.nonce.lock", &lock_path)) {
    v.error = "DENIED: lock path";
    return v;
  }
  std::error_code ec;
  fs::create_directories(lock_path.parent_path(), ec);
  if (fs::is_regular_file(lock_path, ec)) {
    std::ifstream in(lock_path);
    std::string existing;
    std::getline(in, existing);
    while (!existing.empty() && (existing.back() == '\n' || existing.back() == '\r')) {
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
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json", &binds)) {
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

EnrollValidation EnforceDeviceBinding(const DeviceBinding& bind, std::string_view device_pub_hex) {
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

bool LoadHubPub32(const fs::path& sysroot, std::vector<uint8_t>* pub) {
  if (!pub)
    return false;
  fs::path pub_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.pub", &pub_path)) {
    return false;
  }
  return plna::crypto::LoadPublicKeyRaw(pub_path.string(), *pub) && pub->size() == 32;
}

// Fail closed: present revoke list must verify under hub pub.
bool VerifyRevokeDoc(const fs::path& sysroot, const nlohmann::json& doc) {
  if (!doc.is_object() || doc.value("plna_revoke_format", 0) != 1)
    return false;
  if (!doc.contains("revoked") || !doc["revoked"].is_array())
    return false;
  if (!doc.contains("sig") || !doc["sig"].is_string())
    return false;
  const auto sig_b64 = doc["sig"].get<std::string>();
  if (sig_b64.empty() || sig_b64 == "UNSIGNED")
    return false;
  std::vector<uint8_t> hub_pub;
  if (!LoadHubPub32(sysroot, &hub_pub))
    return false;
  std::vector<uint8_t> sig;
  try {
    sig = plna::crypto::Base64Decode(sig_b64);
  } catch (...) {
    return false;
  }
  if (sig.size() != 64)
    return false;
  const auto payload = EnrollCanonicalPayload(doc);
  return plna::crypto::VerifyEd25519(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
      sig,
      hub_pub);
}

}  // namespace

nlohmann::json LoadRevokeList(const fs::path& sysroot) {
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json", &path)) {
    return nlohmann::json::object();
  }
  return LoadJsonFile(path);
}

bool IsDeviceRevoked(const fs::path& sysroot, std::string_view device_pub_hex) {
  if (!std::regex_match(std::string(device_pub_hex), kPubHexRe))
    return false;
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json", &path)) {
    return false;
  }
  std::error_code ec;
  if (!fs::is_regular_file(path, ec))
    return false;
  const auto doc = LoadJsonFile(path);
  // Corrupt/unsigned CRL → fail closed (deny consume / treat as revoked).
  if (!VerifyRevokeDoc(sysroot, doc))
    return true;
  for (const auto& e : doc["revoked"]) {
    if (!e.is_object())
      continue;
    const auto pub = e.value("device_pub", "");
    if (plna::crypto::SecureEqual(pub, std::string(device_pub_hex)))
      return true;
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
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json", &path)) {
    ScrubSeed(&seed);
    r.error = "DENIED: revoke path";
    return r;
  }
  auto doc = LoadJsonFile(path);
  if (fs::is_regular_file(path) && !doc.empty() && doc.contains("sig") && doc["sig"].is_string() &&
      doc["sig"].get<std::string>() != "UNSIGNED" && !VerifyRevokeDoc(sysroot, doc)) {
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
  doc["revoked"].push_back(nlohmann::json{{"device_pub", req.device_pub_hex},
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
  if (!WriteJsonAtomic0600(path, doc)) {
    r.error = "DENIED: write revoke";
    return r;
  }

  // Mark binding revoked when scope known.
  if (!req.scope.empty()) {
    fs::path binds;
    if (JoinUnder(sysroot, fs::path("data") / "hub" / "device_bindings.json", &binds)) {
      auto bj = LoadJsonFile(binds);
      if (bj.contains("by_scope") && bj["by_scope"].is_object() &&
          bj["by_scope"].contains(req.scope)) {
        bj["by_scope"][req.scope]["revoked"] = true;
        bj["by_scope"][req.scope]["revoked_at"] = now_unix;
        (void)WriteJsonAtomic0600(binds, bj);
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
  if (!JoinUnder(terminal_root, fs::path("data") / "system" / "device.pub", &pub_path)) {
    v.ok = true;  // no local device key yet
    return v;
  }
  std::error_code ec;
  if (!fs::is_regular_file(pub_path, ec)) {
    v.ok = true;
    return v;
  }
  fs::path crl_path;
  if (JoinUnder(hub_root, fs::path("data") / "hub" / "device_revoke.json", &crl_path) &&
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
  for (const char* leaf : {"enroll.json",
                           "enroll.hub.pub",
                           "device_role",
                           "device.seed",
                           "device.pub",
                           "enroll.nonce.lock",
                           "kiosk.json",
                           "site_enroll_epoch.json"}) {
    fs::path p;
    if (JoinUnder(terminal_root, fs::path("data") / "system" / leaf, &p)) {
      fs::remove(p, ec);
    }
  }
  v.ok = false;
  v.error = "REVOKED: device wiped to blank";
  return v;
}

namespace {

bool VerifySiteEpochDoc(const fs::path& sysroot, const nlohmann::json& doc) {
  std::vector<uint8_t> hub_pub;
  if (!LoadHubPub32(sysroot, &hub_pub))
    return false;
  return VerifySiteEpochDocument(doc, hub_pub);
}

// Shared by floor + terminal watermark: jailed openat read of {"epoch": N}.
// -1 = deny/corrupt, 0 = missing, >=0 = epoch (floor allows 0).
std::int64_t LoadUnsignedEpochFieldUnder(const fs::path& sysroot,
                                         std::string_view rel_posix,
                                         const fs::path& rel_path) {
  fs::path jailed;
  if (!JoinUnder(sysroot, rel_path, &jailed))
    return -1;
  std::string raw;
  bool missing = false;
  if (!ReadFileUnderNoFollow(sysroot, rel_posix, &raw, &missing))
    return missing ? 0 : -1;
  nlohmann::json doc;
  try {
    doc = nlohmann::json::parse(raw);
  } catch (...) {
    return -1;
  }
  if (!doc.is_object() || !doc.contains("epoch") || !doc["epoch"].is_number_integer())
    return -1;
  try {
    const auto e = doc["epoch"].get<std::int64_t>();
    return e < 0 ? -1 : e;
  } catch (...) {
    return -1;
  }
}

bool RaiseMonotonicEpochJson(const fs::path& sysroot,
                             std::string_view /*rel_posix*/,
                             const fs::path& rel_path,
                             std::int64_t (*load)(const fs::path&),
                             std::int64_t epoch) {
  if (epoch < 1)
    return false;
  const auto cur = load(sysroot);
  if (cur < 0)
    return false;
  if (epoch < cur)
    return false;
  if (epoch == cur)
    return true;
  fs::path path;
  if (!JoinUnder(sysroot, rel_path, &path))
    return false;
  return WriteJsonAtomic0600(path, nlohmann::json{{"epoch", epoch}});
}

// Ed25519 over EnrollCanonicalPayload; shared by site_epoch + hub_rotate docs.
bool VerifyEnrollStyleSig(const nlohmann::json& doc, std::span<const uint8_t> hub_pub32) {
  if (hub_pub32.size() != 32)
    return false;
  if (!doc.contains("sig") || !doc["sig"].is_string())
    return false;
  const auto sig_b64 = doc["sig"].get<std::string>();
  if (sig_b64.empty() || sig_b64 == "UNSIGNED")
    return false;
  std::vector<uint8_t> sig;
  try {
    sig = plna::crypto::Base64Decode(sig_b64);
  } catch (...) {
    return false;
  }
  if (sig.size() != 64)
    return false;
  const auto payload = EnrollCanonicalPayload(doc);
  return plna::crypto::VerifyEd25519(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
      sig,
      hub_pub32);
}

bool EpochFieldAtLeastOne(const nlohmann::json& doc) {
  if (!doc.contains("epoch") || !doc["epoch"].is_number_integer())
    return false;
  try {
    return doc["epoch"].get<std::int64_t>() >= 1;
  } catch (...) {
    return false;
  }
}

// Raise-only Hub floor so deleting the signed file cannot reset epoch→1.
std::int64_t LoadHubSiteEpochFloor(const fs::path& sysroot) {
  return LoadUnsignedEpochFieldUnder(sysroot,
                                     "data/hub/site_enroll_epoch.floor",
                                     fs::path("data") / "hub" / "site_enroll_epoch.floor");
}

bool RaiseHubSiteEpochFloor(const fs::path& sysroot, std::int64_t epoch) {
  return RaiseMonotonicEpochJson(sysroot,
                                 "data/hub/site_enroll_epoch.floor",
                                 fs::path("data") / "hub" / "site_enroll_epoch.floor",
                                 &LoadHubSiteEpochFloor,
                                 epoch);
}

bool WriteSignedSiteEpoch(const fs::path& sysroot,
                          std::int64_t epoch,
                          std::int64_t now_unix,
                          std::span<const uint8_t> seed) {
  if (epoch < 1 || seed.size() != 32)
    return false;
  const auto floor = LoadHubSiteEpochFloor(sysroot);
  if (floor < 0)
    return false;
  if (epoch < floor)
    return false;  // refuse signed write below floor
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "site_enroll_epoch.json", &path))
    return false;
  nlohmann::json doc{{"plna_site_epoch_format", 1},
                     {"epoch", epoch},
                     {"bumped_at", now_unix},
                     {"exp", now_unix + 10L * 365L * 24L * 3600L},
                     {"sig", "UNSIGNED"}};
  if (!SignEnrollProfile(doc, seed))
    return false;
  if (!WriteJsonAtomic0600(path, doc))
    return false;
  return RaiseHubSiteEpochFloor(sysroot, epoch);
}

}  // namespace

std::int64_t LoadHubSiteEnrollEpoch(const fs::path& sysroot) {
  constexpr std::string_view kRel = "data/hub/site_enroll_epoch.json";
  fs::path jailed;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "site_enroll_epoch.json", &jailed))
    return -1;
  std::string raw;
  bool missing = false;
  if (!ReadFileUnderNoFollow(sysroot, kRel, &raw, &missing))
    return missing ? 0 : -1;
  nlohmann::json doc;
  try {
    doc = nlohmann::json::parse(raw);
  } catch (...) {
    return -1;
  }
  // Signed Hub epoch (unlike unsigned floor / terminal watermark).
  if (!doc.is_object() || doc.empty() || !VerifySiteEpochDoc(sysroot, doc))
    return -1;
  try {
    return doc["epoch"].get<std::int64_t>();
  } catch (...) {
    return -1;
  }
}

std::int64_t EnsureHubSiteEnrollEpoch(const fs::path& sysroot, std::int64_t now_unix) {
  const auto cur = LoadHubSiteEnrollEpoch(sysroot);
  if (cur > 0)
    return cur;
  if (cur < 0)
    return -1;
  const auto floor = LoadHubSiteEpochFloor(sysroot);
  if (floor < 0)
    return -1;
  // Missing signed file: recreate at floor (never below prior high-water).
  const std::int64_t recreate = floor > 0 ? floor : 1;
  std::vector<uint8_t> seed;
  if (!LoadHubSeed(sysroot, &seed))
    return -1;
  const bool ok = WriteSignedSiteEpoch(sysroot, recreate, now_unix, seed);
  ScrubSeed(&seed);
  return ok ? recreate : -1;
}

SiteEpochBumpResult BumpHubSiteEnrollEpoch(const fs::path& sysroot, std::int64_t now_unix) {
  SiteEpochBumpResult r;
  if (sysroot.empty() || now_unix < 1) {
    r.error = "DENIED: bump args";
    return r;
  }
  const std::int64_t cur = LoadHubSiteEnrollEpoch(sysroot);
  if (cur < 0) {
    r.error = "DENIED: site_enroll_epoch corrupt";
    return r;
  }
  const std::int64_t floor = LoadHubSiteEpochFloor(sysroot);
  if (floor < 0) {
    r.error = "DENIED: site_enroll_epoch floor";
    return r;
  }
  const std::int64_t base = cur > floor ? cur : floor;
  const std::int64_t next = (base == 0) ? 1 : (base + 1);
  if (next < 1 || next <= base) {
    r.error = "DENIED: epoch decrease";
    return r;
  }
  std::vector<uint8_t> seed;
  if (!LoadHubSeed(sysroot, &seed)) {
    r.error = "DENIED: site-hub.seed";
    return r;
  }
  if (!WriteSignedSiteEpoch(sysroot, next, now_unix, seed)) {
    ScrubSeed(&seed);
    r.error = "DENIED: sign site_enroll_epoch";
    return r;
  }
  ScrubSeed(&seed);
  r.ok = true;
  r.epoch = next;
  return r;
}

std::int64_t LoadTerminalSiteEnrollEpoch(const fs::path& sysroot) {
  // Literal rel + openat(O_NOFOLLOW): JoinUnder jails --root; never ifstream(tainted).
  return LoadUnsignedEpochFieldUnder(sysroot,
                                     "data/system/site_enroll_epoch.json",
                                     fs::path("data") / "system" / "site_enroll_epoch.json");
}

bool RaiseTerminalSiteEnrollEpoch(const fs::path& sysroot, std::int64_t epoch) {
  return RaiseMonotonicEpochJson(sysroot,
                                 "data/system/site_enroll_epoch.json",
                                 fs::path("data") / "system" / "site_enroll_epoch.json",
                                 &LoadTerminalSiteEnrollEpoch,
                                 epoch);
}

EnrollValidation CheckSiteEnrollEpoch(const fs::path& sysroot, const nlohmann::json& profile) {
  EnrollValidation v;
  const auto wm = LoadTerminalSiteEnrollEpoch(sysroot);
  if (wm < 0) {
    v.error = "DENIED: site_enroll_epoch store";
    return v;
  }
  if (wm == 0) {
    v.ok = true;  // no watermark yet — pre-epoch enrolls still valid until apply/LAN raise
    return v;
  }
  if (!profile.contains("site_enroll_epoch") || !profile["site_enroll_epoch"].is_number_integer()) {
    v.error = "DENIED: site_enroll_epoch missing";
    return v;
  }
  std::int64_t pe = 0;
  try {
    pe = profile["site_enroll_epoch"].get<std::int64_t>();
  } catch (...) {
    v.error = "DENIED: site_enroll_epoch";
    return v;
  }
  if (pe < wm) {
    v.error = "DENIED: site_enroll_epoch stale";
    return v;
  }
  v.ok = true;
  return v;
}

bool VerifySiteEpochDocument(const nlohmann::json& doc, std::span<const uint8_t> hub_pub32) {
  if (!doc.is_object() || doc.value("plna_site_epoch_format", 0) != 1)
    return false;
  if (!EpochFieldAtLeastOne(doc))
    return false;
  return VerifyEnrollStyleSig(doc, hub_pub32);
}

EnrollValidation ApplyLanSiteEnrollEpoch(const fs::path& sysroot, const nlohmann::json& doc) {
  EnrollValidation v;
  fs::path pub_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.hub.pub", &pub_path)) {
    v.error = "DENIED: enroll.hub.pub path";
    return v;
  }
  std::error_code ec;
  if (!fs::is_regular_file(pub_path, ec) || ec) {
    v.error = "DENIED: enroll.hub.pub";
    return v;
  }
  std::vector<uint8_t> pub;
  try {
    if (!plna::crypto::LoadPublicKeyRaw(pub_path.string(), pub) || pub.size() != 32) {
      v.error = "DENIED: enroll.hub.pub";
      return v;
    }
  } catch (...) {
    v.error = "DENIED: enroll.hub.pub";
    return v;
  }
  if (!VerifySiteEpochDocument(doc, pub)) {
    v.error = "DENIED: site_enroll_epoch sig";
    return v;
  }
  std::int64_t epoch = 0;
  try {
    epoch = doc["epoch"].get<std::int64_t>();
  } catch (...) {
    v.error = "DENIED: site_enroll_epoch";
    return v;
  }
  if (!RaiseTerminalSiteEnrollEpoch(sysroot, epoch)) {
    v.error = "DENIED: site_enroll_epoch watermark";
    return v;
  }
  v.ok = true;
  return v;
}

namespace {

bool WriteRaw32Atomic0600(const fs::path& path, std::span<const uint8_t> raw32) {
  if (raw32.size() != 32)
    return false;
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  const auto tmp = path.string() + ".tmp";
  fs::remove(tmp, ec);
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    return false;
  const ssize_t n = ::write(fd, raw32.data(), 32);
  if (::fchmod(fd, 0600) != 0) {
    ::close(fd);
    fs::remove(tmp, ec);
    return false;
  }
  ::close(fd);
  if (n != 32) {
    fs::remove(tmp, ec);
    return false;
  }
  fs::rename(tmp, path, ec);
  return !ec;
}

bool ResignHubEnrollUnderNewSeed(const fs::path& sysroot, std::span<const uint8_t> new_seed) {
  fs::path enroll_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.json", &enroll_path))
    return false;
  std::error_code ec;
  if (!fs::is_regular_file(enroll_path, ec))
    return true;  // Hub cell without enroll.json — keys still rotated
  auto doc = LoadJsonFile(enroll_path);
  if (doc.empty())
    return false;
  doc.erase("enrolled_at");
  doc.erase("device_pub");
  doc["sig"] = "UNSIGNED";
  if (!SignEnrollProfile(doc, new_seed))
    return false;
  doc["enrolled_at"] = doc.value("iat", 0);
  return WriteJsonAtomic0600(enroll_path, doc);
}

bool ResignRevokeUnderNewSeed(const fs::path& sysroot,
                              std::span<const uint8_t> new_seed,
                              std::int64_t now_unix) {
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "device_revoke.json", &path))
    return false;
  std::error_code ec;
  nlohmann::json doc;
  if (fs::is_regular_file(path, ec)) {
    doc = LoadJsonFile(path);
    if (doc.empty())
      doc = nlohmann::json::object();
  } else {
    return true;  // no CRL yet
  }
  if (!doc.contains("plna_revoke_format"))
    doc["plna_revoke_format"] = 1;
  if (!doc.contains("revoked") || !doc["revoked"].is_array())
    doc["revoked"] = nlohmann::json::array();
  doc["exp"] = now_unix + 10L * 365L * 24L * 3600L;
  doc["sig"] = "UNSIGNED";
  if (!SignRevokeDoc(doc, new_seed))
    return false;
  return WriteJsonAtomic0600(path, doc);
}

}  // namespace

bool VerifyHubRotateDocument(const nlohmann::json& doc,
                             std::span<const uint8_t> hub_pub32,
                             std::span<const uint8_t> recovery_pub32) {
  if (!doc.is_object() || doc.value("plna_hub_rotate_format", 0) != 2)
    return false;
  if (!EpochFieldAtLeastOne(doc))
    return false;
  // Rotate announce must carry the replacement Hub pubkey (hex).
  if (!doc.contains("new_hub_pub") || !doc["new_hub_pub"].is_string())
    return false;
  if (!std::regex_match(doc["new_hub_pub"].get<std::string>(), kPubHexRe))
    return false;
  if (recovery_pub32.size() != 32)
    return false;
  if (!doc.contains("recovery_sig") || !doc["recovery_sig"].is_string())
    return false;
  if (!VerifyEnrollStyleSig(doc, hub_pub32))
    return false;
  // recovery_sig covers the same canonical body (sig + recovery_sig stripped).
  std::vector<uint8_t> rsig;
  try {
    rsig = plna::crypto::Base64Decode(doc["recovery_sig"].get<std::string>());
  } catch (...) {
    return false;
  }
  if (rsig.size() != 64)
    return false;
  const auto payload = EnrollCanonicalPayload(doc);
  return plna::crypto::VerifyEd25519(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
      rsig,
      recovery_pub32);
}

// Lost-Hub Step 2: Shamir 3-of-5 gates hub key rotation. Signs hub_key_rotate.json
// with the old seed + recovery attest, writes a fresh site-hub.seed/pub (TPM seal),
// bumps site_enroll_epoch, resigns hub enroll + device revoke under the new key,
// then writes the LAN announce last. Fail closed on share mismatch, key mismatch,
// or any write/sign error; scrub seeds on every deny path. Shares never via argv.
HubKeyRotateResult RotateHubSiteKeys(const fs::path& sysroot,
                                     const std::vector<std::string>& recovery_shares,
                                     std::int64_t now_unix) {
  HubKeyRotateResult r;
  if (sysroot.empty() || now_unix < 1) {
    r.error = "DENIED: rotate args";
    return r;
  }
  // Gate: recovery shares prove physical custody before any key material moves.
  std::string master;
  auto gate = plna::harden::CombineRecoveryShares(sysroot.string(), recovery_shares, &master);
  if (!gate.ok) {
    if (!master.empty()) {
      explicit_bzero(master.data(), master.size());
      master.clear();
    }
    r.error = gate.error.empty() ? "DENIED: recovery shares" : gate.error;
    return r;
  }
  auto persist = plna::harden::PersistRecoveryAttestPub(sysroot.string(), master);
  if (!persist.ok) {
    if (!master.empty()) {
      explicit_bzero(master.data(), master.size());
      master.clear();
    }
    r.error = persist.error.empty() ? "DENIED: recovery.pub" : persist.error;
    return r;
  }
  std::vector<uint8_t> recovery_seed;
  if (!plna::harden::DeriveRecoveryAttestSeed(master, &recovery_seed) ||
      recovery_seed.size() != 32) {
    if (!master.empty()) {
      explicit_bzero(master.data(), master.size());
      master.clear();
    }
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: recovery attest";
    return r;
  }
  if (!master.empty()) {
    explicit_bzero(master.data(), master.size());
    master.clear();
  }

  // Load current Hub identity; refuse rotate if seed/pub disagree.
  std::vector<uint8_t> old_seed;
  if (!LoadHubSeed(sysroot, &old_seed)) {
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: site-hub.seed";
    return r;
  }
  std::vector<uint8_t> old_pub;
  if (!LoadHubPub32(sysroot, &old_pub) || old_pub.size() != 32) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: site-hub.pub";
    return r;
  }
  {
    std::vector<uint8_t> derived;
    if (!plna::crypto::PublicKeyFromSeed(old_seed, derived) || derived != old_pub) {
      ScrubSeed(&old_seed);
      ScrubSeed(&derived);
      ScrubSeed(&recovery_seed);
      r.error = "DENIED: hub key mismatch";
      return r;
    }
    ScrubSeed(&derived);
  }

  // next epoch is raise-only vs both signed epoch and durable floor.
  const std::int64_t ensured = EnsureHubSiteEnrollEpoch(sysroot, now_unix);
  if (ensured < 1) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: site_enroll_epoch";
    return r;
  }
  const std::int64_t floor = LoadHubSiteEpochFloor(sysroot);
  if (floor < 0) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: site_enroll_epoch floor";
    return r;
  }
  const std::int64_t next = (ensured > floor ? ensured : floor) + 1;

  // Fresh Ed25519 Hub keypair; announce signed by OLD hub seed + recovery attest.
  plna::crypto::Ed25519KeyPair kp;
  try {
    kp = plna::crypto::GenerateEd25519KeyPair();
  } catch (...) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    r.error = "DENIED: keygen";
    return r;
  }
  if (kp.private_key.size() != 32 || kp.public_key.size() != 32) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    ScrubSeed(&kp.private_key);
    ScrubSeed(&kp.public_key);
    r.error = "DENIED: keygen size";
    return r;
  }
  const std::string new_pub_hex = plna::crypto::ToHex(kp.public_key);

  nlohmann::json rotate_doc{{"plna_hub_rotate_format", 2},
                            {"epoch", next},
                            {"new_hub_pub", new_pub_hex},
                            {"rotated_at", now_unix},
                            {"exp", now_unix + 10L * 365L * 24L * 3600L},
                            {"sig", "UNSIGNED"}};
  if (!SignEnrollProfile(rotate_doc, old_seed)) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    ScrubSeed(&kp.private_key);
    ScrubSeed(&kp.public_key);
    r.error = "DENIED: sign rotate";
    return r;
  }
  try {
    const auto payload = EnrollCanonicalPayload(rotate_doc);
    const auto rsig = plna::crypto::SignEd25519(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()),
        recovery_seed);
    if (rsig.size() != 64) {
      ScrubSeed(&old_seed);
      ScrubSeed(&recovery_seed);
      ScrubSeed(&kp.private_key);
      ScrubSeed(&kp.public_key);
      r.error = "DENIED: recovery_sig";
      return r;
    }
    rotate_doc["recovery_sig"] = plna::crypto::Base64Encode(rsig);
  } catch (...) {
    ScrubSeed(&old_seed);
    ScrubSeed(&recovery_seed);
    ScrubSeed(&kp.private_key);
    ScrubSeed(&kp.public_key);
    r.error = "DENIED: recovery_sig";
    return r;
  }
  ScrubSeed(&recovery_seed);
  // Keep old_seed until success — roll back partial key rewrite (claim-style fail closed).

  fs::path seed_path;
  fs::path pub_path;
  fs::path enroll_pub;
  fs::path rotate_path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.seed", &seed_path) ||
      !JoinUnder(sysroot, fs::path("data") / "hub" / "keys" / "site-hub.pub", &pub_path) ||
      !JoinUnder(sysroot, fs::path("data") / "system" / "enroll.hub.pub", &enroll_pub) ||
      !JoinUnder(sysroot, fs::path("data") / "hub" / "hub_key_rotate.json", &rotate_path)) {
    ScrubSeed(&old_seed);
    ScrubSeed(&kp.private_key);
    ScrubSeed(&kp.public_key);
    r.error = "DENIED: hub key path";
    return r;
  }

  bool keys_touched = false;
  bool epoch_bumped = false;
  auto fail_rollback = [&](const std::string& err) -> HubKeyRotateResult {
    if (keys_touched && old_seed.size() == 32 && old_pub.size() == 32) {
      (void)WriteRaw32Atomic0600(seed_path, old_seed);
      std::string seal_err;
      (void)plna::harden::TpmSeal(sysroot.string(), "site-hub", old_seed, seal_err);
      const auto st = plna::harden::ProbeTpm(sysroot.string());
      if (st.hardware_seal)
        (void)ShredHubSeedPlaintext(sysroot);
      (void)WriteRaw32Atomic0600(pub_path, old_pub);
      (void)WriteRaw32Atomic0600(enroll_pub, old_pub);
      (void)ResignHubEnrollUnderNewSeed(sysroot, old_seed);
      (void)ResignRevokeUnderNewSeed(sysroot, old_seed, now_unix);
      // Floor is raise-only: if next was committed, re-sign next under old key.
      if (epoch_bumped)
        (void)WriteSignedSiteEpoch(sysroot, next, now_unix, old_seed);
      std::error_code ec;
      fs::remove(rotate_path, ec);
    }
    ScrubSeed(&old_seed);
    ScrubSeed(&kp.private_key);
    ScrubSeed(&kp.public_key);
    r.error = err;
    return r;
  };

  // Commit new keys + resign first; write LAN announce last (no orphan announce).
  if (!WriteRaw32Atomic0600(seed_path, kp.private_key))
    return fail_rollback("DENIED: write site-hub.seed");
  keys_touched = true;
  {
    std::string seal_err;
    if (!plna::harden::TpmSeal(sysroot.string(), "site-hub", kp.private_key, seal_err))
      return fail_rollback(std::string("DENIED: site-hub seal: ") + seal_err);
    const auto st = plna::harden::ProbeTpm(sysroot.string());
    if (st.hardware_seal && !ShredHubSeedPlaintext(sysroot))
      return fail_rollback("DENIED: shred site-hub.seed");
  }
  if (!WriteRaw32Atomic0600(pub_path, kp.public_key))
    return fail_rollback("DENIED: write site-hub.pub");
  if (!WriteRaw32Atomic0600(enroll_pub, kp.public_key))
    return fail_rollback("DENIED: write enroll.hub.pub");
  if (!ResignHubEnrollUnderNewSeed(sysroot, kp.private_key))
    return fail_rollback("DENIED: resign hub enroll");
  if (!ResignRevokeUnderNewSeed(sysroot, kp.private_key, now_unix))
    return fail_rollback("DENIED: resign revoke");
  if (!WriteSignedSiteEpoch(sysroot, next, now_unix, kp.private_key))
    return fail_rollback("DENIED: site_enroll_epoch after rotate");
  epoch_bumped = true;
  if (!WriteJsonAtomic0600(rotate_path, rotate_doc))
    return fail_rollback("DENIED: write rotate announce");
  ScrubSeed(&old_seed);
  ScrubSeed(&kp.private_key);
  ScrubSeed(&kp.public_key);
  r.ok = true;
  r.epoch = next;
  r.new_hub_pub_hex = new_pub_hex;
  return r;
}

EnrollValidation ApplyLanHubKeyRotate(const fs::path& sysroot, const nlohmann::json& doc) {
  EnrollValidation v;
  if (!doc.is_object() || doc.value("plna_hub_rotate_format", 0) != 2) {
    v.error = "DENIED: hub_rotate format";
    return v;
  }
  std::string new_hex;
  try {
    new_hex = doc.at("new_hub_pub").get<std::string>();
  } catch (...) {
    v.error = "DENIED: hub_rotate new_hub_pub";
    return v;
  }
  if (!std::regex_match(new_hex, kPubHexRe)) {
    v.error = "DENIED: hub_rotate new_hub_pub";
    return v;
  }
  std::vector<uint8_t> new_pub;
  try {
    new_pub = plna::crypto::FromHex(new_hex);
  } catch (...) {
    v.error = "DENIED: hub_rotate new_hub_pub";
    return v;
  }
  if (new_pub.size() != 32) {
    v.error = "DENIED: hub_rotate new_hub_pub";
    return v;
  }

  fs::path pub_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.hub.pub", &pub_path)) {
    v.error = "DENIED: enroll.hub.pub path";
    return v;
  }
  std::error_code ec;
  if (!fs::is_regular_file(pub_path, ec) || ec) {
    v.error = "DENIED: enroll.hub.pub";
    return v;
  }
  std::vector<uint8_t> cur;
  try {
    if (!plna::crypto::LoadPublicKeyRaw(pub_path.string(), cur) || cur.size() != 32) {
      v.error = "DENIED: enroll.hub.pub";
      return v;
    }
  } catch (...) {
    v.error = "DENIED: enroll.hub.pub";
    return v;
  }

  // Already on the new pub — idempotent (do not re-verify old-key signature).
  if (cur == new_pub) {
    v.ok = true;
    return v;
  }

  fs::path rec_path;
  if (!JoinUnder(sysroot, fs::path("data") / "system" / "enroll.recovery.pub", &rec_path)) {
    v.error = "DENIED: enroll.recovery.pub path";
    return v;
  }
  if (!fs::is_regular_file(rec_path, ec) || ec) {
    v.error = "DENIED: enroll.recovery.pub";
    return v;
  }
  std::vector<uint8_t> recovery_pub;
  try {
    if (!plna::crypto::LoadPublicKeyRaw(rec_path.string(), recovery_pub) ||
        recovery_pub.size() != 32) {
      v.error = "DENIED: enroll.recovery.pub";
      return v;
    }
  } catch (...) {
    v.error = "DENIED: enroll.recovery.pub";
    return v;
  }
  if (!VerifyHubRotateDocument(doc, cur, recovery_pub)) {
    v.error = "DENIED: hub_rotate sig";
    return v;
  }
  std::int64_t epoch = 0;
  try {
    epoch = doc["epoch"].get<std::int64_t>();
  } catch (...) {
    v.error = "DENIED: hub_rotate epoch";
    return v;
  }
  // Pub swap before watermark — avoid raising epoch without adopting new_hub_pub.
  if (!WriteRaw32Atomic0600(pub_path, new_pub)) {
    v.error = "DENIED: hub_rotate write pub";
    return v;
  }
  if (!RaiseTerminalSiteEnrollEpoch(sysroot, epoch)) {
    v.error = "DENIED: hub_rotate watermark";
    return v;
  }
  v.ok = true;
  return v;
}

namespace {

nlohmann::json LoadRoomsDoc(const fs::path& sysroot) {
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "rooms.json", &path))
    return nlohmann::json::object();
  auto doc = LoadJsonFile(path);
  if (doc.empty()) {
    doc = nlohmann::json{{"plna_rooms_format", 1}, {"by_scope", nlohmann::json::object()}};
  }
  if (!doc.contains("by_scope") || !doc["by_scope"].is_object())
    doc["by_scope"] = nlohmann::json::object();
  if (!doc.contains("plna_rooms_format"))
    doc["plna_rooms_format"] = 1;
  return doc;
}

bool RoomNameOk(std::string_view name) {
  if (name.empty() || name.size() > 256)
    return false;
  if (name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
      name.find("..") != std::string::npos || name.find('\0') != std::string::npos)
    return false;
  return true;
}

std::vector<HubRoom> RoomsFromDoc(const nlohmann::json& doc) {
  std::vector<HubRoom> out;
  const auto& by = doc.value("by_scope", nlohmann::json::object());
  if (!by.is_object())
    return out;
  for (auto it = by.begin(); it != by.end(); ++it) {
    if (!it.value().is_object())
      continue;
    HubRoom r;
    r.scope = it.key();
    if (!ScopeOk(r.scope))
      continue;
    r.room_name = it.value().value("room_name", "");
    r.device_role = it.value().value("device_role", "");
    try {
      r.updated_at = it.value().value("updated_at", 0);
    } catch (...) {
      r.updated_at = 0;
    }
    out.push_back(std::move(r));
  }
  std::sort(
      out.begin(), out.end(), [](const HubRoom& a, const HubRoom& b) { return a.scope < b.scope; });
  return out;
}

}  // namespace

HubRoomsResult ListHubRooms(const fs::path& sysroot) {
  HubRoomsResult r;
  if (sysroot.empty()) {
    r.error = "DENIED: rooms root";
    return r;
  }
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "rooms.json", &path)) {
    r.error = "DENIED: rooms path";
    return r;
  }
  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) {
    r.ok = true;
    return r;
  }
  const auto doc = LoadRoomsDoc(sysroot);
  if (doc.value("plna_rooms_format", 0) != 1) {
    r.error = "DENIED: rooms format";
    return r;
  }
  r.rooms = RoomsFromDoc(doc);
  r.ok = true;
  return r;
}

HubRoomsResult UpsertHubRoom(const fs::path& sysroot,
                             std::string_view scope,
                             std::string_view room_name,
                             std::string_view device_role,
                             std::int64_t now_unix) {
  HubRoomsResult r;
  if (sysroot.empty() || now_unix < 1) {
    r.error = "DENIED: room args";
    return r;
  }
  const std::string sc(scope);
  const std::string nm(room_name);
  const std::string role(device_role);
  if (!ScopeOk(sc) || !RoomNameOk(nm) || !std::regex_match(role, kRolePathRe) ||
      !DeviceRoleKnown(role) || role == "site.hub") {
    r.error = "DENIED: room fields";
    return r;
  }
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "rooms.json", &path)) {
    r.error = "DENIED: rooms path";
    return r;
  }
  auto doc = LoadRoomsDoc(sysroot);
  doc["plna_rooms_format"] = 1;
  doc["by_scope"][sc] =
      nlohmann::json{{"room_name", nm}, {"device_role", role}, {"updated_at", now_unix}};
  if (!WriteJsonAtomic0600(path, doc)) {
    r.error = "DENIED: write rooms";
    return r;
  }
  r.rooms = RoomsFromDoc(doc);
  r.ok = true;
  return r;
}

HubRoomsResult DeleteHubRoom(const fs::path& sysroot, std::string_view scope) {
  HubRoomsResult r;
  if (sysroot.empty()) {
    r.error = "DENIED: room args";
    return r;
  }
  const std::string sc(scope);
  if (!ScopeOk(sc)) {
    r.error = "DENIED: room scope";
    return r;
  }
  fs::path path;
  if (!JoinUnder(sysroot, fs::path("data") / "hub" / "rooms.json", &path)) {
    r.error = "DENIED: rooms path";
    return r;
  }
  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) {
    r.ok = true;
    return r;
  }
  auto doc = LoadRoomsDoc(sysroot);
  if (doc.value("plna_rooms_format", 0) != 1) {
    r.error = "DENIED: rooms format";
    return r;
  }
  if (doc["by_scope"].contains(sc))
    doc["by_scope"].erase(sc);
  if (!WriteJsonAtomic0600(path, doc)) {
    r.error = "DENIED: write rooms";
    return r;
  }
  r.rooms = RoomsFromDoc(doc);
  r.ok = true;
  return r;
}

}  // namespace plna::catalog
