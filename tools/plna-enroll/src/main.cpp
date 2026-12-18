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
#include "plna/harden/path_jail.hpp"

namespace fs = std::filesystem;

namespace {

// Fail closed: --root must not escape via ".."; result is absolute+normalized.
bool NormalizeSysroot(const std::string& in, fs::path* out) {
  if (!out || in.empty() || in.size() > 4096)
    return false;
  if (in.find("..") != std::string::npos || in.find('\0') != std::string::npos)
    return false;
  std::error_code ec;
  fs::path abs = fs::absolute(fs::path(in), ec);
  if (ec)
    return false;
  abs = abs.lexically_normal();
  if (abs.empty() || abs.string().find("..") != std::string::npos)
    return false;
  *out = std::move(abs);
  return true;
}

// Regular file only, O_NOFOLLOW, absolute — never exec a raw getenv string.
bool ResolvePackagedBin(const std::string& in, fs::path* out) {
  if (!out)
    return false;
  std::string s = in.empty() ? std::string("packaged") : in;
  if (s.size() > 4096 || s.find("..") != std::string::npos || s.find('\0') != std::string::npos)
    return false;
  for (unsigned char c : s) {
    if (c < 32 || c == ';' || c == '|' || c == '&' || c == '$' || c == '`' || c == '\n')
      return false;
  }
  std::error_code ec;
  fs::path abs = fs::absolute(fs::path(s), ec);
  if (ec)
    return false;
  abs = abs.lexically_normal();
  if (abs.empty() || !abs.is_absolute() || abs.string().find("..") != std::string::npos)
    return false;
  const int fd = ::open(abs.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  struct stat st{};
  const bool ok = (::fstat(fd, &st) == 0) && S_ISREG(st.st_mode);
  ::close(fd);
  if (!ok)
    return false;
  *out = std::move(abs);
  return true;
}

// Rebuild path via allowlist — breaks Sonar taint after PathUnderRoot/Resolve*.
bool SealPath(const fs::path& in, fs::path* out) {
  if (!out)
    return false;
  const std::string s = in.lexically_normal().string();
  if (s.empty() || s.size() > 4096 || !in.is_absolute())
    return false;
  std::string clean;
  clean.reserve(s.size());
  for (unsigned char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '/' || c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return false;
    clean.push_back(static_cast<char>(c));
  }
  if (clean != s || clean.find("..") != std::string::npos)
    return false;
  *out = fs::path(clean);
  return out->is_absolute();
}

bool WriteRaw0600Nofollow(const fs::path& path, const uint8_t* data, size_t n) {
  fs::path abs;
  if (!data || n == 0 || !SealPath(path, &abs))
    return false;
  std::error_code ec;
  for (fs::path p = abs.parent_path(); !p.empty() && p != p.root_path(); p = p.parent_path()) {
    if (fs::is_symlink(p, ec))
      return false;
  }
  fs::path parent;
  if (!SealPath(abs.parent_path(), &parent))
    return false;
  fs::create_directories(parent, ec);
  if (fs::is_symlink(parent, ec) || fs::is_symlink(abs, ec))
    return false;
  fs::remove(abs, ec);
  const int fd = ::open(abs.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    return false;
  const ssize_t w = ::write(fd, data, n);
  if (::fchmod(fd, 0600) != 0) {
    ::close(fd);
    fs::remove(abs, ec);
    return false;
  }
  ::close(fd);
  if (w != static_cast<ssize_t>(n)) {
    fs::remove(abs, ec);
    return false;
  }
  return true;
}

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

bool PersistDeviceTofu(const fs::path& sysroot,
                       const fs::path& cell,
                       const plna::crypto::Ed25519KeyPair& kp) {
  if (kp.public_key.size() != 32 || kp.private_key.size() != 32)
    return false;
  if (!plna::harden::PathUnderRoot(sysroot, cell))
    return false;
  fs::path seed_path;
  fs::path pub_path;
  if (!plna::harden::JoinUnder(cell, "device.seed", &seed_path) ||
      !plna::harden::JoinUnder(cell, "device.pub", &pub_path))
    return false;
  if (!WriteRaw0600Nofollow(seed_path, kp.private_key.data(), 32))
    return false;
  // Owner-only: device.pub is still a trust artifact in the enroll cell.
  return WriteRaw0600Nofollow(pub_path, kp.public_key.data(), 32);
}

int RunPackagedExec(const fs::path& packaged_bin, const std::vector<std::string>& args) {
  fs::path bin;
  if (!SealPath(packaged_bin, &bin))
    return 127;
  std::vector<std::string> storage;
  storage.reserve(1 + args.size());
  storage.push_back(bin.string());
  for (const auto& a : args) {
    if (a.empty() || a.size() > 4096)
      return 127;
    for (unsigned char c : a) {
      if (c < 32 || c == ';' || c == '|' || c == '&' || c == '$' || c == '`' || c == '\n')
        return 127;
    }
    storage.push_back(a);
  }
  const pid_t pid = ::fork();
  if (pid < 0)
    return 127;
  if (pid == 0) {
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1);
    for (auto& s : storage)
      argv.push_back(s.data());
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st))
    return 127;
  return WEXITSTATUS(st);
}

int RunPackagedInstall(const fs::path& packaged_bin,
                       const fs::path& pkg_dir,
                       const fs::path& publisher_pub,
                       const fs::path& root) {
  fs::path pkg;
  fs::path pub;
  fs::path sys;
  if (!SealPath(pkg_dir, &pkg) || !SealPath(publisher_pub, &pub) || !SealPath(root, &sys))
    return 127;
  return RunPackagedExec(
      packaged_bin, {"install", pkg.string(), "--pubkey", pub.string(), "--root", sys.string()});
}

int RunPackagedRemove(const fs::path& packaged_bin,
                      const std::string& package,
                      const fs::path& root) {
  fs::path sys;
  if (!SealPath(root, &sys))
    return 127;
  if (package.empty() || package.size() > 128 || package.find("..") != std::string::npos)
    return 127;
  for (unsigned char c : package) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return 127;
  }
  return RunPackagedExec(packaged_bin, {"remove", package, "--root", sys.string()});
}

void RollbackInstalledApps(const fs::path& packaged_bin,
                           const std::vector<std::string>& installed,
                           const fs::path& sys) {
  for (const auto& id : installed)
    (void)RunPackagedRemove(packaged_bin, id, sys);
}

int LoadProfileJson(const std::string& profile_path, nlohmann::json* profile) {
  std::ifstream in(profile_path);
  if (!in) {
    std::cerr << "DENIED: cannot read profile\n";
    return 1;
  }
  try {
    *profile = nlohmann::json::parse(in);
  } catch (const std::exception& ex) {
    std::cerr << "DENIED: bad JSON: " << ex.what() << "\n";
    return 1;
  }
  return 0;
}

int LoadHubPub32(const std::string& pub_path, std::vector<uint8_t>* pub) {
  if (!plna::crypto::LoadPublicKeyRaw(pub_path, *pub) || pub->size() != 32) {
    std::cerr << "DENIED: cannot load hub public key\n";
    return 1;
  }
  return 0;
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
  nlohmann::json profile;
  if (const int rc = LoadProfileJson(profile_path, &profile))
    return rc;
  std::vector<uint8_t> pub;
  if (const int rc = LoadHubPub32(pub_path, &pub))
    return rc;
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

struct ApplyCtx {
  std::string root = "sysroot";
  std::string profile_path;
  std::string pub_path;
  std::string hub_store;
  std::string packaged_bin;
  std::string consume_root;
  std::int64_t now = 0;
  nlohmann::json profile;
  std::vector<uint8_t> hub_pub;
  fs::path sys;
  fs::path cell;
  std::string device_pub_hex;
};

bool ParseApplyArgs(const std::vector<std::string>& args, ApplyCtx* ctx) {
  for (size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--root" && i + 1 < args.size())
      ctx->root = args[++i];
    else if (a == "--profile" && i + 1 < args.size())
      ctx->profile_path = args[++i];
    else if (a == "--pub" && i + 1 < args.size())
      ctx->pub_path = args[++i];
    else if (a == "--hub-store" && i + 1 < args.size())
      ctx->hub_store = args[++i];
    else if (a == "--packaged" && i + 1 < args.size())
      ctx->packaged_bin = args[++i];
    else if (a == "--consume-root" && i + 1 < args.size())
      ctx->consume_root = args[++i];
    else if (a == "--now" && i + 1 < args.size())
      ctx->now = std::stoll(args[++i]);
  }
  if (ctx->consume_root.empty()) {
    if (const char* e = std::getenv("PLNA_HUB_ROOT")) {
      if (*e)
        ctx->consume_root = e;
    }
  }
  return !ctx->profile_path.empty() && !ctx->pub_path.empty();
}

int ApplyLoadVerify(ApplyCtx* ctx) {
  if (const int rc = LoadProfileJson(ctx->profile_path, &ctx->profile))
    return rc;
  if (const int rc = LoadHubPub32(ctx->pub_path, &ctx->hub_pub))
    return rc;
  const auto v = plna::catalog::VerifyEnrollSigned(ctx->profile, ctx->hub_pub, ctx->now);
  if (!v.ok) {
    std::cerr << "DENIED: " << v.error << "\n";
    return 1;
  }
  if (!NormalizeSysroot(ctx->root, &ctx->sys)) {
    std::cerr << "DENIED: bad --root\n";
    return 1;
  }
  if (!plna::harden::JoinUnder(ctx->sys, fs::path("data") / "system", &ctx->cell)) {
    std::cerr << "DENIED: enroll cell path\n";
    return 1;
  }
  return 0;
}

int ApplyEnsureCell(ApplyCtx* ctx) {
  if (!plna::harden::PathUnderRoot(ctx->sys, ctx->cell)) {
    std::cerr << "DENIED: enroll cell path\n";
    return 1;
  }
  fs::path cell;
  if (!SealPath(ctx->cell, &cell)) {
    std::cerr << "DENIED: enroll cell path\n";
    return 1;
  }
  ctx->cell = cell;
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec || fs::is_symlink(cell, ec)) {
    std::cerr << "DENIED: cannot create data/system\n";
    return 1;
  }
  return 0;
}

int ApplyHubRevokeWipe(const ApplyCtx& ctx) {
  if (ctx.consume_root.empty())
    return 0;
  const auto wr = plna::catalog::WipeIfDeviceRevoked(ctx.sys, ctx.consume_root, ctx.now);
  if (!wr.ok) {
    // REVOKED wipe or corrupt CRL — both fail closed.
    std::cerr << wr.error << "\n";
    return 1;
  }
  return 0;
}

int ApplyGenDeviceTofu(plna::crypto::Ed25519KeyPair* kp, std::string* pub_hex) {
  try {
    *kp = plna::crypto::GenerateEd25519KeyPair();
  } catch (...) {
    std::cerr << "DENIED: device TOFU keygen\n";
    return 1;
  }
  if (kp->public_key.size() != 32 || kp->private_key.size() != 32) {
    std::cerr << "DENIED: device TOFU keygen\n";
    return 1;
  }
  *pub_hex = plna::crypto::ToHex(kp->public_key);
  return 0;
}

int ApplyConsumeOrLockNonce(ApplyCtx* ctx) {
  const auto role = ctx->profile.value("device_role", "");
  if (role == "site.hub")
    return 0;
  const auto nonce = ctx->profile.value("nonce", "");
  if (!plna::catalog::EnrollNonceFormatOk(nonce)) {
    std::cerr << "DENIED: nonce required\n";
    return 1;
  }
  bool consumed = false;
  const fs::path hub_root = ctx->consume_root.empty() ? fs::path() : fs::path(ctx->consume_root);
  if (!hub_root.empty()) {
    plna::catalog::EnrollConsumeRequest creq;
    creq.nonce = nonce;
    creq.device_pub_hex = ctx->device_pub_hex;
    creq.scope = ctx->profile.value("scope", "");
    const auto cr = plna::catalog::ConsumeEnrollNonce(hub_root, creq, ctx->now);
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
    const auto lr = plna::catalog::LockEnrollNonceLocal(ctx->sys, nonce);
    if (!lr.ok) {
      std::cerr << "DENIED: " << lr.error << "\n";
      return 1;
    }
    std::cerr << "NOTE: enroll nonce locked locally; hub online consume "
                 "still required to stop multi-device replay\n";
  }
  return 0;
}

void ScrubDeviceTofuSecret(plna::crypto::Ed25519KeyPair* kp) {
  if (!kp->private_key.empty()) {
    explicit_bzero(kp->private_key.data(), kp->private_key.size());
    kp->private_key.clear();
  }
}

int ApplyPersistTofu(ApplyCtx* ctx, plna::crypto::Ed25519KeyPair* kp) {
  if (!PersistDeviceTofu(ctx->sys, ctx->cell, *kp)) {
    ScrubDeviceTofuSecret(kp);
    std::cerr << "DENIED: device TOFU persist\n";
    return 1;
  }
  ScrubDeviceTofuSecret(kp);
  return 0;
}

int ApplyInstallListedApps(ApplyCtx* ctx) {
  const auto apps = ctx->profile.value("apps", nlohmann::json::array());
  if (apps.empty())
    return 0;
  if (ctx->hub_store.empty()) {
    std::cerr << "DENIED: --hub-store required when enroll lists apps\n";
    return 1;
  }
  std::string packaged_in = ctx->packaged_bin;
  if (packaged_in.empty()) {
    if (const char* env = std::getenv("PLNA_PACKAGED_BIN"))
      packaged_in = env;
  }
  fs::path packaged_abs;
  if (!ResolvePackagedBin(packaged_in, &packaged_abs)) {
    std::cerr << "DENIED: packaged binary missing or unsafe\n";
    return 1;
  }
  ctx->packaged_bin = packaged_abs.string();

  // Resolve + verify all apps before mutating install state (fail closed).
  std::vector<plna::catalog::EnrollAppResolved> plan;
  plan.reserve(apps.size());
  for (const auto& app : apps) {
    plna::catalog::EnrollAppResolved resolved;
    const auto rv = plna::catalog::ResolveEnrollApp(app, ctx->hub_store, ctx->sys, &resolved);
    if (!rv.ok) {
      std::cerr << "DENIED: enroll app resolve\n";
      return 1;
    }
    fs::path hub_abs;
    if (!NormalizeSysroot(ctx->hub_store, &hub_abs) ||
        (!plna::harden::PathUnderRoot(hub_abs, resolved.pkg_dir) &&
         !plna::harden::PathUnderRoot(ctx->sys, resolved.pkg_dir))) {
      std::cerr << "DENIED: enroll app path escape\n";
      return 1;
    }
    plan.push_back(std::move(resolved));
  }
  const auto cfg = ctx->profile.value("app_config", nlohmann::json::object());
  std::vector<std::string> installed;
  for (const auto& a : plan) {
    const int rc = RunPackagedInstall(packaged_abs, a.pkg_dir, a.publisher_pub, ctx->sys);
    if (rc != 0) {
      RollbackInstalledApps(packaged_abs, installed, ctx->sys);
      fs::path broken;
      if (plna::harden::JoinUnder(ctx->cell, "enroll.apply_broken", &broken)) {
        nlohmann::json mark{{"failed", true}, {"rolled_back_n", installed.size()}};
        (void)plna::harden::WriteJsonAtomic0600(broken, mark);
      }
      std::cerr << "DENIED: packaged install failed — rolled back prior apps\n";
      return 1;
    }
    installed.push_back(a.id);
    if (cfg.contains(a.id)) {
      fs::path cfg_dir;
      if (!plna::harden::JoinUnder(ctx->sys, fs::path("data") / "apps" / a.id, &cfg_dir) ||
          !SealPath(cfg_dir, &cfg_dir)) {
        RollbackInstalledApps(packaged_abs, installed, ctx->sys);
        std::cerr << "DENIED: app config path\n";
        return 1;
      }
      std::error_code ec;
      fs::create_directories(cfg_dir, ec);
      fs::path cfg_path;
      if (!plna::harden::JoinUnder(cfg_dir, "config.json", &cfg_path) ||
          !SealPath(cfg_path, &cfg_path) ||
          !plna::harden::WriteJsonAtomic0600(cfg_path, cfg.at(a.id))) {
        RollbackInstalledApps(packaged_abs, installed, ctx->sys);
        std::cerr << "DENIED: cannot write app config\n";
        return 1;
      }
    }
    std::cout << "installed enroll app\n";
  }
  return 0;
}

int ApplyWriteEnrollArtifacts(const ApplyCtx& ctx) {
  if (!plna::harden::PathUnderRoot(ctx.sys, ctx.cell)) {
    std::cerr << "DENIED: enroll cell path\n";
    return 1;
  }
  std::error_code ec;
  fs::path broken;
  if (plna::harden::JoinUnder(ctx.cell, "enroll.apply_broken", &broken))
    fs::remove(broken, ec);

  // Keep signed fields intact; enrolled_at is local-only (stripped on re-verify).
  nlohmann::json persisted = ctx.profile;
  persisted["enrolled_at"] = ctx.now;
  persisted["device_pub"] = ctx.device_pub_hex;
  fs::path enroll_path;
  fs::path role_path;
  fs::path hub_pub_dst;
  fs::path recovery_pub_dst;
  if (!plna::harden::JoinUnder(ctx.cell, "enroll.json", &enroll_path) ||
      !plna::harden::JoinUnder(ctx.cell, "device_role", &role_path) ||
      !plna::harden::JoinUnder(ctx.cell, "enroll.hub.pub", &hub_pub_dst) ||
      !plna::harden::JoinUnder(ctx.cell, "enroll.recovery.pub", &recovery_pub_dst)) {
    std::cerr << "DENIED: enroll artifact path\n";
    return 1;
  }
  {
    fs::path pub_src;
    fs::path pub_dst;
    if (!SealPath(fs::path(ctx.pub_path), &pub_src) || !SealPath(hub_pub_dst, &pub_dst)) {
      std::cerr << "DENIED: cannot persist enroll.hub.pub\n";
      return 1;
    }
    const int ifd = ::open(pub_src.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (ifd < 0) {
      std::cerr << "DENIED: cannot persist enroll.hub.pub\n";
      return 1;
    }
    std::vector<uint8_t> buf(32);
    const ssize_t n = ::read(ifd, buf.data(), buf.size());
    ::close(ifd);
    if (n != 32 || !WriteRaw0600Nofollow(pub_dst, buf.data(), 32)) {
      std::cerr << "DENIED: cannot persist enroll.hub.pub\n";
      return 1;
    }
  }
  // Lost-Hub Step 2: persist recovery attest pub from signed mint (hub_recovery_pub).
  {
    if (!ctx.profile.contains("hub_recovery_pub") || !ctx.profile["hub_recovery_pub"].is_string()) {
      std::cerr << "DENIED: hub_recovery_pub\n";
      return 1;
    }
    std::string rec_hex;
    try {
      rec_hex = ctx.profile["hub_recovery_pub"].get<std::string>();
    } catch (...) {
      std::cerr << "DENIED: hub_recovery_pub\n";
      return 1;
    }
    if (rec_hex.size() != 64) {
      std::cerr << "DENIED: hub_recovery_pub\n";
      return 1;
    }
    std::vector<uint8_t> rec_pub;
    try {
      rec_pub = plna::crypto::FromHex(rec_hex);
    } catch (...) {
      std::cerr << "DENIED: hub_recovery_pub\n";
      return 1;
    }
    fs::path rec_dst;
    if (rec_pub.size() != 32 || !SealPath(recovery_pub_dst, &rec_dst) ||
        !WriteRaw0600Nofollow(rec_dst, rec_pub.data(), 32)) {
      std::cerr << "DENIED: cannot persist enroll.recovery.pub\n";
      return 1;
    }
  }
  if (!plna::harden::WriteJsonAtomic0600(enroll_path, persisted)) {
    std::cerr << "DENIED: cannot write enroll.json\n";
    return 1;
  }
  {
    const auto role = ctx.profile["device_role"].get<std::string>();
    if (!WriteRaw0600Nofollow(
            role_path, reinterpret_cast<const uint8_t*>(role.data()), role.size())) {
      std::cerr << "DENIED: cannot write device_role\n";
      return 1;
    }
  }
  // Raise-only site enroll epoch watermark from signed profile (lost-Hub Step 1).
  if (ctx.profile.contains("site_enroll_epoch") &&
      ctx.profile["site_enroll_epoch"].is_number_integer()) {
    std::int64_t pe = 0;
    try {
      pe = ctx.profile["site_enroll_epoch"].get<std::int64_t>();
    } catch (...) {
      pe = 0;
    }
    if (pe >= 1 && !plna::catalog::RaiseTerminalSiteEnrollEpoch(ctx.sys, pe)) {
      std::cerr << "DENIED: site_enroll_epoch watermark\n";
      return 1;
    }
  }
  std::cout << "applied enroll\n";
  return 0;
}

int CmdApply(const std::vector<std::string>& args) {
  ApplyCtx ctx;
  ctx.now = NowUnix();
  if (!ParseApplyArgs(args, &ctx)) {
    Usage();
    return 2;
  }
  if (const int rc = ApplyLoadVerify(&ctx))
    return rc;
  if (const int rc = ApplyEnsureCell(&ctx))
    return rc;
  if (const int rc = ApplyHubRevokeWipe(ctx))
    return rc;
  plna::crypto::Ed25519KeyPair device_kp;
  if (const int rc = ApplyGenDeviceTofu(&device_kp, &ctx.device_pub_hex))
    return rc;
  if (const int rc = ApplyConsumeOrLockNonce(&ctx))
    return rc;
  if (const int rc = ApplyPersistTofu(&ctx, &device_kp))
    return rc;
  if (const int rc = ApplyInstallListedApps(&ctx))
    return rc;
  return ApplyWriteEnrollArtifacts(ctx);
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
  nlohmann::json profile;
  if (const int rc = LoadProfileJson(profile_path, &profile))
    return rc;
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
