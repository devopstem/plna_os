#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/catalog/enroll.hpp"
#include "plna/catalog/enroll_apps.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/catalog/enroll_mint.hpp"
#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"

namespace fs = std::filesystem;

namespace {

void Usage() {
  std::cerr << "plna-enroll — hub enroll mint / verify / apply / qr (ADR-011/012)\n"
            << "  plna-enroll mint   --role <id> --site <id> --scope <id> "
               "[--name <label>] --exp <unix> --priv <seed32.raw> -o <out.json>\n"
               "                     [--hub-id <id>] [--hub-ipv4 <a.b.c.d>] "
               "[--hub-host <name>] [--hub-port <n>]\n"
               "                     (operator/debug; production mint = securityd)\n"
            << "  plna-enroll verify --profile <file.json> --pub <pubkey32.raw> "
               "[--now <unix>]\n"
            << "  plna-enroll apply  --root <sysroot> --profile <file.json> "
               "--pub <pubkey32.raw> [--hub-store <dir>] [--packaged <bin>] "
               "[--consume-root <hub-sysroot>] [--now <unix>]\n"
            << "  plna-enroll qr     --profile <file.json> [-o <payload.txt>]\n"
            << "Fail closed: unsigned, expired, unknown role, non-hub URL, bad sig,\n"
            << "  missing nonce (non-site.hub), sha256 mismatch, packaged install.\n";
}

std::string RandomNonceHexCli() {
  std::vector<uint8_t> raw(16);
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return {};
  const ssize_t n = ::read(fd, raw.data(), raw.size());
  ::close(fd);
  if (n != 16)
    return {};
  return plna::crypto::ToHex(raw);
}

bool PersistDeviceTofu(const fs::path& cell, const plna::crypto::Ed25519KeyPair& kp) {
  if (kp.public_key.size() != 32 || kp.private_key.size() != 32)
    return false;
  const auto seed_path = cell / "device.seed";
  const auto pub_path = cell / "device.pub";
  {
    std::ofstream o(seed_path, std::ios::binary | std::ios::trunc);
    if (!o)
      return false;
    o.write(reinterpret_cast<const char*>(kp.private_key.data()), 32);
  }
  if (::chmod(seed_path.c_str(), 0600) != 0)
    return false;
  {
    std::ofstream o(pub_path, std::ios::binary | std::ios::trunc);
    if (!o)
      return false;
    o.write(reinterpret_cast<const char*>(kp.public_key.data()), 32);
  }
  // Owner-only: device.pub is still a trust artifact in the enroll cell.
  return ::chmod(pub_path.c_str(), 0600) == 0;
}

int RunPackagedInstall(const fs::path& packaged_bin,
                       const fs::path& pkg_dir,
                       const fs::path& publisher_pub,
                       const fs::path& root) {
  const pid_t pid = ::fork();
  if (pid < 0)
    return 127;
  if (pid == 0) {
    std::string bin = packaged_bin.string();
    std::string dir = pkg_dir.string();
    std::string pub = publisher_pub.string();
    std::string rt = root.string();
    char* argv[] = {bin.data(),
                    const_cast<char*>("install"),
                    dir.data(),
                    const_cast<char*>("--pubkey"),
                    pub.data(),
                    const_cast<char*>("--root"),
                    rt.data(),
                    nullptr};
    ::execv(argv[0], argv);
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st))
    return 127;
  return WEXITSTATUS(st);
}

int RunPackagedRemove(const fs::path& packaged_bin,
                      const std::string& package,
                      const fs::path& root) {
  const pid_t pid = ::fork();
  if (pid < 0)
    return 127;
  if (pid == 0) {
    std::string bin = packaged_bin.string();
    std::string pkg = package;
    std::string rt = root.string();
    char* argv[] = {bin.data(),
                    const_cast<char*>("remove"),
                    pkg.data(),
                    const_cast<char*>("--root"),
                    rt.data(),
                    nullptr};
    ::execv(argv[0], argv);
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st))
    return 127;
  return WEXITSTATUS(st);
}

std::int64_t NowUnix() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int CmdMint(const std::vector<std::string>& args) {
  std::string role, site, scope, name, priv_path, out_path;
  std::string hub_id, hub_ipv4, hub_host;
  int hub_port = 0;
  bool hub_port_set = false;
  std::int64_t exp = 0;
  for (size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--role" && i + 1 < args.size())
      role = args[++i];
    else if (a == "--site" && i + 1 < args.size())
      site = args[++i];
    else if (a == "--scope" && i + 1 < args.size())
      scope = args[++i];
    else if (a == "--name" && i + 1 < args.size())
      name = args[++i];
    else if (a == "--exp" && i + 1 < args.size())
      exp = std::stoll(args[++i]);
    else if (a == "--priv" && i + 1 < args.size())
      priv_path = args[++i];
    else if (a == "--hub-id" && i + 1 < args.size())
      hub_id = args[++i];
    else if (a == "--hub-ipv4" && i + 1 < args.size())
      hub_ipv4 = args[++i];
    else if (a == "--hub-host" && i + 1 < args.size())
      hub_host = args[++i];
    else if (a == "--hub-port" && i + 1 < args.size()) {
      hub_port = std::stoi(args[++i]);
      hub_port_set = true;
    } else if ((a == "-o" || a == "--out") && i + 1 < args.size())
      out_path = args[++i];
  }
  if (role.empty() || site.empty() || scope.empty() || priv_path.empty() || out_path.empty() ||
      exp < 1) {
    Usage();
    return 2;
  }
  const bool any_hub = !hub_id.empty() || !hub_ipv4.empty() || !hub_host.empty() || hub_port_set;
  if (any_hub && (hub_id.empty() || (hub_ipv4.empty() && hub_host.empty()) || !hub_port_set ||
                  hub_port < 1 || hub_port > 65535)) {
    std::cerr << "DENIED: hub requires --hub-id, --hub-port, and --hub-ipv4 "
                 "and/or --hub-host\n";
    return 1;
  }
  if (!plna::catalog::DeviceRoleKnown(role)) {
    std::cerr << "DENIED: unknown device_role\n";
    return 1;
  }
  std::vector<uint8_t> seed;
  if (!plna::crypto::LoadPrivateKeyRaw(priv_path, seed) || seed.size() != 32) {
    std::cerr << "DENIED: cannot load 32-byte private seed\n";
    return 1;
  }
  auto draft = plna::catalog::MakeEnrollDraft(role, site, scope, name, exp);
  if (role != "site.hub") {
    const auto nonce = RandomNonceHexCli();
    if (!plna::catalog::EnrollNonceFormatOk(nonce)) {
      std::cerr << "DENIED: nonce entropy\n";
      return 1;
    }
    draft["nonce"] = nonce;
  }
  if (any_hub) {
    nlohmann::json hub{{"id", hub_id}, {"port", hub_port}};
    if (!hub_ipv4.empty())
      hub["ipv4"] = hub_ipv4;
    if (!hub_host.empty())
      hub["host"] = hub_host;
    draft["hub"] = std::move(hub);
  }
  if (!plna::catalog::SignEnrollProfile(draft, seed)) {
    std::cerr << "DENIED: sign failed\n";
    return 1;
  }
  auto check = plna::catalog::ValidateEnrollProfile(draft);
  if (!check.ok) {
    std::cerr << "DENIED: " << check.error << "\n";
    return 1;
  }
  std::ofstream out(out_path);
  if (!out) {
    std::cerr << "DENIED: cannot write " << out_path << "\n";
    return 1;
  }
  out << draft.dump(2) << "\n";
  std::cout << "minted " << out_path << " role=" << role << " scope=" << scope << "\n";
  return 0;
}

int CmdVerify(const std::vector<std::string>& args) {
  std::string profile_path, pub_path;
  std::int64_t now = NowUnix();
  for (size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--profile" && i + 1 < args.size())
      profile_path = args[++i];
    else if (a == "--pub" && i + 1 < args.size())
      pub_path = args[++i];
    else if (a == "--now" && i + 1 < args.size())
      now = std::stoll(args[++i]);
  }
  if (profile_path.empty() || pub_path.empty()) {
    Usage();
    return 2;
  }
  std::ifstream in(profile_path);
  if (!in) {
    std::cerr << "DENIED: cannot read profile\n";
    return 1;
  }
  nlohmann::json profile;
  try {
    profile = nlohmann::json::parse(in);
  } catch (const std::exception& ex) {
    std::cerr << "DENIED: bad JSON: " << ex.what() << "\n";
    return 1;
  }
  std::vector<uint8_t> pub;
  if (!plna::crypto::LoadPublicKeyRaw(pub_path, pub) || pub.size() != 32) {
    std::cerr << "DENIED: cannot load hub public key\n";
    return 1;
  }
  const auto v = plna::catalog::VerifyEnrollSigned(profile, pub, now);
  if (!v.ok) {
    std::cerr << "DENIED: " << v.error << "\n";
    return 1;
  }
  std::cout << "OK enroll role=" << profile.value("device_role", "")
            << " site=" << profile.value("site_id", "") << " scope=" << profile.value("scope", "")
            << "\n";
  return 0;
}

int CmdApply(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string profile_path, pub_path, hub_store, packaged_bin, consume_root;
  std::int64_t now = NowUnix();
  for (size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (a == "--profile" && i + 1 < args.size())
      profile_path = args[++i];
    else if (a == "--pub" && i + 1 < args.size())
      pub_path = args[++i];
    else if (a == "--hub-store" && i + 1 < args.size())
      hub_store = args[++i];
    else if (a == "--packaged" && i + 1 < args.size())
      packaged_bin = args[++i];
    else if (a == "--consume-root" && i + 1 < args.size())
      consume_root = args[++i];
    else if (a == "--now" && i + 1 < args.size())
      now = std::stoll(args[++i]);
  }
  if (consume_root.empty()) {
    if (const char* e = std::getenv("PLNA_HUB_ROOT")) {
      if (*e)
        consume_root = e;
    }
  }
  if (profile_path.empty() || pub_path.empty()) {
    Usage();
    return 2;
  }
  std::ifstream in(profile_path);
  if (!in) {
    std::cerr << "DENIED: cannot read profile\n";
    return 1;
  }
  nlohmann::json profile;
  try {
    profile = nlohmann::json::parse(in);
  } catch (const std::exception& ex) {
    std::cerr << "DENIED: bad JSON: " << ex.what() << "\n";
    return 1;
  }
  std::vector<uint8_t> pub;
  if (!plna::crypto::LoadPublicKeyRaw(pub_path, pub) || pub.size() != 32) {
    std::cerr << "DENIED: cannot load hub public key\n";
    return 1;
  }
  const auto v = plna::catalog::VerifyEnrollSigned(profile, pub, now);
  if (!v.ok) {
    std::cerr << "DENIED: " << v.error << "\n";
    return 1;
  }

  const fs::path sys(root);
  const fs::path cell = sys / "data" / "system";
  {
    std::error_code ec;
    fs::create_directories(cell, ec);
    if (ec) {
      std::cerr << "DENIED: cannot create data/system\n";
      return 1;
    }
  }

  // Hub CRL first (before rotating TOFU keys): wipe blank if listed.
  if (!consume_root.empty()) {
    const auto wr = plna::catalog::WipeIfDeviceRevoked(sys, consume_root, now);
    if (!wr.ok) {
      // REVOKED wipe or corrupt CRL — both fail closed.
      std::cerr << wr.error << "\n";
      return 1;
    }
  }

  // Generate TOFU in memory; persist to disk only after consume/lock succeeds.
  plna::crypto::Ed25519KeyPair device_kp;
  try {
    device_kp = plna::crypto::GenerateEd25519KeyPair();
  } catch (...) {
    std::cerr << "DENIED: device TOFU keygen\n";
    return 1;
  }
  if (device_kp.public_key.size() != 32 || device_kp.private_key.size() != 32) {
    std::cerr << "DENIED: device TOFU keygen\n";
    return 1;
  }
  const std::string device_pub_hex = plna::crypto::ToHex(device_kp.public_key);

  // One-time nonce: prefer hub consume (securityd nonce store); else local lock.
  const auto role = profile.value("device_role", "");
  if (role != "site.hub") {
    const auto nonce = profile.value("nonce", "");
    if (!plna::catalog::EnrollNonceFormatOk(nonce)) {
      std::cerr << "DENIED: nonce required\n";
      return 1;
    }
    bool consumed = false;
    const fs::path hub_root = consume_root.empty() ? fs::path() : fs::path(consume_root);
    if (!hub_root.empty()) {
      plna::catalog::EnrollConsumeRequest creq;
      creq.nonce = nonce;
      creq.device_pub_hex = device_pub_hex;
      creq.scope = profile.value("scope", "");
      const auto cr = plna::catalog::ConsumeEnrollNonce(hub_root, creq, now);
      if (cr.ok) {
        consumed = true;
      } else if (cr.error.find("already consumed") != std::string::npos ||
                 cr.error.find("binding mismatch") != std::string::npos ||
                 cr.error.find("device revoked") != std::string::npos ||
                 cr.error.find("scope mismatch") != std::string::npos ||
                 cr.error.find("expired") != std::string::npos) {
        // Hard deny — never fall through to local lock.
        std::cerr << "DENIED: " << cr.error << "\n";
        return 1;
      }
      // unknown hub store only → local lock (offline residual risk)
    }
    if (!consumed) {
      const auto lr = plna::catalog::LockEnrollNonceLocal(sys, nonce);
      if (!lr.ok) {
        std::cerr << "DENIED: " << lr.error << "\n";
        return 1;
      }
      std::cerr << "NOTE: enroll nonce locked locally; hub online consume "
                   "still required to stop multi-device replay\n";
    }
  }

  if (!PersistDeviceTofu(cell, device_kp)) {
    if (!device_kp.private_key.empty()) {
      explicit_bzero(device_kp.private_key.data(), device_kp.private_key.size());
    }
    std::cerr << "DENIED: device TOFU persist\n";
    return 1;
  }
  if (!device_kp.private_key.empty()) {
    explicit_bzero(device_kp.private_key.data(), device_kp.private_key.size());
    device_kp.private_key.clear();
  }

  const auto apps = profile.value("apps", nlohmann::json::array());
  if (!apps.empty()) {
    if (hub_store.empty()) {
      std::cerr << "DENIED: --hub-store required when enroll lists apps\n";
      return 1;
    }
    if (packaged_bin.empty()) {
      if (const char* env = std::getenv("PLNA_PACKAGED_BIN")) {
        packaged_bin = env;
      } else {
        packaged_bin = "packaged";
      }
    }
    std::error_code ec;
    if (!fs::exists(packaged_bin, ec)) {
      std::cerr << "DENIED: packaged binary missing: " << packaged_bin << "\n";
      return 1;
    }

    // Resolve + verify all apps before mutating install state (fail closed).
    std::vector<plna::catalog::EnrollAppResolved> plan;
    plan.reserve(apps.size());
    for (const auto& app : apps) {
      plna::catalog::EnrollAppResolved resolved;
      const auto rv = plna::catalog::ResolveEnrollApp(app, hub_store, sys, &resolved);
      if (!rv.ok) {
        std::cerr << "DENIED: " << rv.error << "\n";
        return 1;
      }
      plan.push_back(std::move(resolved));
    }
    std::vector<std::string> installed;
    for (const auto& a : plan) {
      const int rc = RunPackagedInstall(packaged_bin, a.pkg_dir, a.publisher_pub, sys);
      if (rc != 0) {
        for (const auto& id : installed) {
          (void)RunPackagedRemove(packaged_bin, id, sys);
        }
        fs::create_directories(sys / "data" / "system");
        std::ofstream br(sys / "data" / "system" / "enroll.apply_broken");
        br << "failed_on=" << a.id << "\nrolled_back=";
        for (size_t i = 0; i < installed.size(); ++i) {
          if (i)
            br << ",";
          br << installed[i];
        }
        br << "\n";
        std::cerr << "DENIED: packaged install failed for " << a.id << " (rc=" << rc
                  << ") — rolled back prior apps\n";
        return 1;
      }
      installed.push_back(a.id);
      const auto cfg = profile.value("app_config", nlohmann::json::object());
      if (cfg.contains(a.id)) {
        const fs::path cfg_dir = sys / "data" / "apps" / a.id;
        fs::create_directories(cfg_dir);
        std::ofstream o(cfg_dir / "config.json");
        if (!o) {
          for (const auto& id : installed) {
            (void)RunPackagedRemove(packaged_bin, id, sys);
          }
          std::cerr << "DENIED: cannot write app config for " << a.id << "\n";
          return 1;
        }
        o << cfg.at(a.id).dump(2) << "\n";
      }
      std::cout << "installed enroll app " << a.id << " v" << a.version << "\n";
    }
  }

  std::error_code ec;
  fs::remove(cell / "enroll.apply_broken", ec);

  // Keep signed fields intact; enrolled_at is local-only (stripped on re-verify).
  nlohmann::json persisted = profile;
  persisted["enrolled_at"] = now;
  persisted["device_pub"] = device_pub_hex;
  const auto enroll_path = cell / "enroll.json";
  const auto role_path = cell / "device_role";
  const auto hub_pub_dst = cell / "enroll.hub.pub";
  {
    std::ifstream pin(pub_path, std::ios::binary);
    std::ofstream pout(hub_pub_dst, std::ios::binary | std::ios::trunc);
    if (!pin || !pout) {
      std::cerr << "DENIED: cannot persist enroll.hub.pub\n";
      return 1;
    }
    pout << pin.rdbuf();
  }
  {
    std::ofstream o(enroll_path);
    if (!o) {
      std::cerr << "DENIED: cannot write enroll.json\n";
      return 1;
    }
    o << persisted.dump(2) << "\n";
  }
  {
    std::ofstream o(role_path);
    if (!o) {
      std::cerr << "DENIED: cannot write device_role\n";
      return 1;
    }
    o << profile["device_role"].get<std::string>() << "\n";
  }
  std::cout << "applied enroll -> " << enroll_path
            << " role=" << profile["device_role"].get<std::string>()
            << " device_pub=" << device_pub_hex.substr(0, 16) << "…\n";
  return 0;
}

int CmdQr(const std::vector<std::string>& args) {
  std::string profile_path, out_path;
  for (size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--profile" && i + 1 < args.size())
      profile_path = args[++i];
    else if ((a == "-o" || a == "--out") && i + 1 < args.size())
      out_path = args[++i];
  }
  if (profile_path.empty()) {
    Usage();
    return 2;
  }
  std::ifstream in(profile_path);
  if (!in) {
    std::cerr << "DENIED: cannot read profile\n";
    return 1;
  }
  nlohmann::json profile;
  try {
    profile = nlohmann::json::parse(in);
  } catch (const std::exception& ex) {
    std::cerr << "DENIED: bad JSON: " << ex.what() << "\n";
    return 1;
  }
  auto check = plna::catalog::ValidateEnrollProfile(profile);
  if (!check.ok) {
    std::cerr << "DENIED: " << check.error << "\n";
    return 1;
  }
  if (profile.value("sig", "") == "UNSIGNED" || profile.value("sig", "").empty()) {
    std::cerr << "DENIED: unsigned profile cannot be QR-packed\n";
    return 1;
  }
  const std::string payload = plna::catalog::EnrollQrPayload(profile);
  if (payload.size() > 2500) {
    std::cerr << "DENIED: QR payload too large (" << payload.size()
              << " bytes); split apps or use hub fetch\n";
    return 1;
  }
  if (out_path.empty()) {
    std::cout << payload << "\n";
  } else {
    std::ofstream o(out_path);
    if (!o) {
      std::cerr << "DENIED: cannot write payload\n";
      return 1;
    }
    o << payload << "\n";
    std::cout << "qr payload bytes=" << payload.size() << " -> " << out_path << "\n";
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i)
    args.emplace_back(argv[i]);
  try {
    const std::string cmd = argv[1];
    if (cmd == "mint")
      return CmdMint(args);
    if (cmd == "verify")
      return CmdVerify(args);
    if (cmd == "apply")
      return CmdApply(args);
    if (cmd == "qr")
      return CmdQr(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "plna-enroll: " << ex.what() << "\n";
    return 1;
  }
}
