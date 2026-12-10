#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

#include "plna/harden/owner_pin.hpp"
#include "plna/harden/policy.hpp"
#include "plna/harden/ro_attest.hpp"
#include "plna/harden/selfcheck.hpp"
#include "plna/harden/tpm.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/sealed_token.hpp"
#include "plna/manifest/manifest.hpp"

#include "enroll_serve.hpp"

namespace fs = std::filesystem;

namespace {

void Usage() {
  std::cerr << "securityd — capability minting + hard-core gate\n"
            << "  securityd serve --root <sysroot>\n"
            << "  securityd selfcheck --root <sysroot>\n"
            << "  securityd write-ro-manifest --root <sysroot>\n"
            << "  securityd tpm-status --root <sysroot>\n"
            << "  securityd tpm-seal --root <sysroot> --name <id> --data <utf8>\n"
            << "  securityd tpm-unseal --root <sysroot> --name <id>\n"
            << "  securityd mint --package <id> --perm <p> [--perm <p>] "
               "--ttl <sec> [--oem-allow] [--secret <s>]\n"
            << "  securityd mint --root <sysroot> --package <id> [--ttl <sec>]\n"
            << "            (permissions from installed manifest.json)\n"
            << "  securityd mint-seal --package <id> --perm <p> ... "
               "--out <path> [--oem-allow]\n"
            << "  securityd check --token <tok> --secret <s> --perm <p>\n"
            << "  securityd check-seal --file <path> --secret <s> --perm <p>\n"
            << "  securityd set-owner-pin --root <sysroot> --pin <pin>\n"
            << "  securityd check-owner-pin --root <sysroot> --pin <pin>\n"
            << "  securityd set-recovery --root <sysroot> --secret <s>\n"
            << "  securityd recover-owner --root <sysroot> --secret <s> "
               "--new-pin <pin>\n";
}

int CmdSetOwnerPin(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string pin;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--pin" && i + 1 < args.size())
      pin = args[++i];
  }
  if (pin.empty()) {
    Usage();
    return 2;
  }
  const auto r = plna::harden::SetOwnerPin(root, pin);
  if (!r.ok) {
    std::cerr << r.error << "\n";
    return 1;
  }
  std::cout << "owner pin set\n";
  return 0;
}

int CmdCheckOwnerPin(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string pin;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--pin" && i + 1 < args.size())
      pin = args[++i];
  }
  if (pin.empty()) {
    Usage();
    return 2;
  }
  const auto r = plna::harden::CheckOwnerPin(root, pin);
  if (!r.ok) {
    std::cerr << r.error << "\n";
    return 1;
  }
  std::cout << "ALLOW owner pin\n";
  return 0;
}

int CmdSetRecovery(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string secret;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
  }
  if (secret.empty()) {
    Usage();
    return 2;
  }
  const auto r = plna::harden::SetRecoverySecret(root, secret);
  if (!r.ok) {
    std::cerr << r.error << "\n";
    return 1;
  }
  std::cout << "recovery secret set (prefer Shamir 3-of-5 shares offline — not enroll QR)\n";
  return 0;
}

int CmdRecoverOwner(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string secret;
  std::string new_pin;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
    else if (args[i] == "--new-pin" && i + 1 < args.size())
      new_pin = args[++i];
  }
  if (secret.empty() || new_pin.empty()) {
    Usage();
    return 2;
  }
  const auto r = plna::harden::RecoverOwnerPin(root, secret, new_pin);
  if (!r.ok) {
    std::cerr << r.error << "\n";
    return 1;
  }
  // Recovery is one-shot: re-set required via set-recovery after claim.
  std::cout << "owner pin reset via recovery (re-issue recovery secret)\n";
  return 0;
}

int CmdTpmStatus(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
  }
  const auto st = plna::harden::ProbeTpm(root);
  std::cout << "trust_level=" << plna::harden::TrustLevelName(st.trust_level) << "\n"
            << "tpm_mode=" << plna::harden::TpmModeName(st.mode) << "\n"
            << "hardware_seal=" << (st.hardware_seal ? "yes" : "no") << "\n"
            << "tss_linked=" << (st.tss_linked ? "yes" : "no") << "\n"
            << "seal_supported=" << (st.seal_supported ? "yes" : "no") << "\n"
            << "detail=" << st.detail << "\n";
  // Exit 0 even on NO-HW-ROOT — status is informational; demos still seal stub.
  return 0;
}

int CmdTpmSeal(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string name;
  std::string data;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--name" && i + 1 < args.size())
      name = args[++i];
    else if (args[i] == "--data" && i + 1 < args.size())
      data = args[++i];
  }
  if (name.empty() || data.empty()) {
    Usage();
    return 2;
  }
  std::vector<std::uint8_t> plain(data.begin(), data.end());
  std::string err;
  if (!plna::harden::TpmSeal(root, name, plain, err)) {
    std::cerr << "tpm-seal failed: " << err << "\n";
    return 1;
  }
  std::cout << "sealed name=" << name << " bytes=" << plain.size() << "\n";
  return 0;
}

int CmdTpmUnseal(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  std::string name;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--name" && i + 1 < args.size())
      name = args[++i];
  }
  if (name.empty()) {
    Usage();
    return 2;
  }
  std::vector<std::uint8_t> plain;
  std::string err;
  if (!plna::harden::TpmUnseal(root, name, plain, err)) {
    std::cerr << "tpm-unseal failed: " << err << "\n";
    return 1;
  }
  std::cout << std::string(plain.begin(), plain.end()) << "\n";
  return 0;
}

std::string ReadText(const fs::path& p) {
  std::ifstream in(p);
  if (!in)
    throw std::runtime_error("cannot read " + p.string());
  return {std::istreambuf_iterator<char>(in), {}};
}

std::uint64_t NowUnix() {
  return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::system_clock::now().time_since_epoch())
                                        .count());
}

// Load non-OEM permissions from an installed package manifest unless oem_allow.
std::vector<std::string> PermsFromInstalledPackage(const fs::path& root,
                                                   const std::string& package,
                                                   bool oem_allow) {
  const auto path = root / "data" / "system" / "packages" / (package + ".json");
  auto m = plna::manifest::Parse(ReadText(path));
  std::vector<std::string> perms;
  for (const auto& p : m.permissions) {
    if (!oem_allow && plna::harden::IsOemRestrictedPermission(p))
      continue;
    perms.push_back(p);
  }
  if (perms.empty()) {
    throw std::runtime_error("no mintable permissions in " + path.string());
  }
  return perms;
}

plna::ipc::CapabilityToken MakeClaims(const std::string& package,
                                      const std::vector<std::string>& perms,
                                      int ttl,
                                      const std::string& audience) {
  return plna::ipc::CapabilityToken{
      .id = "cap-" + package + "-" + std::to_string(NowUnix()),
      .package = package,
      .permissions = perms,
      .expires_unix = NowUnix() + static_cast<std::uint64_t>(ttl),
      .audience = audience,
  };
}

bool ParseMintArgs(const std::vector<std::string>& args,
                   std::string& package,
                   std::string& secret,
                   std::string& audience,
                   int& ttl,
                   std::vector<std::string>& perms,
                   bool& oem_allow,
                   std::string& root,
                   fs::path* out_path) {
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--package" && i + 1 < args.size())
      package = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
    else if (args[i] == "--ttl" && i + 1 < args.size())
      ttl = std::stoi(args[++i]);
    else if (args[i] == "--audience" && i + 1 < args.size())
      audience = args[++i];
    else if (args[i] == "--perm" && i + 1 < args.size())
      perms.push_back(args[++i]);
    else if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--oem-allow")
      oem_allow = true;
    else if (out_path && args[i] == "--out" && i + 1 < args.size())
      *out_path = args[++i];
  }
  return !package.empty() && (!perms.empty() || !root.empty());
}

int CmdWriteRoManifest(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
  }
  std::string err;
  if (!plna::harden::WriteRoManifest(root, err)) {
    std::cerr << "write-ro-manifest failed: " << err << "\n";
    return 1;
  }
  std::string detail;
  if (!plna::harden::VerifyRoManifest(root, detail)) {
    std::cerr << "write-ro-manifest verify failed: " << detail << "\n";
    return 1;
  }
  std::cout << "ro_manifest ok — " << detail << "\n";
  return 0;
}

int CmdSelfCheck(const std::vector<std::string>& args) {
  std::string root = "sysroot";
  bool require_assets = false;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size())
      root = args[++i];
    else if (args[i] == "--require-assets")
      require_assets = true;
  }
  const auto report = plna::harden::RunSelfCheck(root, require_assets);
  for (const auto& it : report.items) {
    std::cout << (it.ok ? "OK   " : "FAIL ") << it.id << " — " << it.detail << "\n";
  }
  std::cout << (report.ok ? "SELFCHECK PASS\n" : "SELFCHECK FAIL\n");
  return report.ok ? 0 : 1;
}

int CmdMint(const std::vector<std::string>& args) {
  std::string package;
  std::string secret = plna::ipc::DefaultIpcSecret();
  std::string audience = "plna.service.*";
  int ttl = 3600;
  bool oem_allow = false;
  std::string root;
  std::vector<std::string> perms;
  if (!ParseMintArgs(args, package, secret, audience, ttl, perms, oem_allow, root, nullptr)) {
    Usage();
    return 2;
  }
  if (perms.empty()) {
    perms = PermsFromInstalledPackage(root, package, oem_allow);
  }
  const auto deny = plna::harden::CheckMintPermissions(perms, oem_allow);
  if (!deny.empty()) {
    std::cerr << "DENIED: " << deny << "\n";
    return 1;
  }
  auto claims = MakeClaims(package, perms, ttl, audience);
  std::cout << plna::ipc::MintToken(claims, secret) << "\n";
  return 0;
}

int CmdMintSeal(const std::vector<std::string>& args) {
  std::string package;
  std::string secret = plna::ipc::DefaultIpcSecret();
  std::string audience = "plna.service.*";
  int ttl = 3600;
  bool oem_allow = false;
  std::string root;
  std::vector<std::string> perms;
  fs::path out;
  if (!ParseMintArgs(args, package, secret, audience, ttl, perms, oem_allow, root, &out) ||
      out.empty()) {
    Usage();
    return 2;
  }
  if (perms.empty()) {
    perms = PermsFromInstalledPackage(root, package, oem_allow);
  }
  const auto deny = plna::harden::CheckMintPermissions(perms, oem_allow);
  if (!deny.empty()) {
    std::cerr << "DENIED: " << deny << "\n";
    return 1;
  }
  auto claims = MakeClaims(package, perms, ttl, audience);
  const auto token = plna::ipc::MintToken(claims, secret);
  std::string err;
  const int fd = plna::ipc::CreateSealedTokenMemfd(token, err);
  if (fd < 0) {
    std::cerr << "seal failed: " << err << "\n";
    return 1;
  }
  std::string sealed;
  if (!plna::ipc::ReadSealedTokenMemfd(fd, sealed, err)) {
    std::cerr << "read sealed failed: " << err << "\n";
    ::close(fd);
    return 1;
  }
  const ssize_t w = ::write(fd, "x", 1);
  const bool write_blocked = (w < 0);
  ::close(fd);

  fs::create_directories(out.parent_path().empty() ? fs::path(".") : out.parent_path());
  std::ofstream file(out, std::ios::binary | std::ios::trunc);
  file << sealed;
  std::cout << "sealed_token_file=" << out << "\n"
            << "bytes=" << sealed.size() << "\n"
            << "write_after_seal_blocked=" << (write_blocked ? "yes" : "no") << "\n";
  return write_blocked ? 0 : 1;
}

int CmdCheck(const std::vector<std::string>& args) {
  std::string token;
  std::string secret = plna::ipc::DefaultIpcSecret();
  std::string perm;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--token" && i + 1 < args.size())
      token = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
    else if (args[i] == "--perm" && i + 1 < args.size())
      perm = args[++i];
  }
  if (token.empty() || perm.empty()) {
    Usage();
    return 2;
  }
  plna::ipc::CapabilityToken claims;
  if (!plna::ipc::VerifyToken(token, secret, claims)) {
    std::cerr << "DENIED: token invalid or expired\n";
    return 1;
  }
  if (!plna::ipc::TokenAllows(claims, perm)) {
    std::cerr << "DENIED: missing permission " << perm << "\n";
    return 1;
  }
  std::cout << "ALLOW  package=" << claims.package << " perm=" << perm << "\n";
  return 0;
}

int CmdCheckSeal(const std::vector<std::string>& args) {
  fs::path file;
  std::string secret = plna::ipc::DefaultIpcSecret();
  std::string perm;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--file" && i + 1 < args.size())
      file = args[++i];
    else if (args[i] == "--secret" && i + 1 < args.size())
      secret = args[++i];
    else if (args[i] == "--perm" && i + 1 < args.size())
      perm = args[++i];
  }
  if (file.empty() || perm.empty()) {
    Usage();
    return 2;
  }
  std::ifstream in(file, std::ios::binary);
  if (!in) {
    std::cerr << "cannot read " << file << "\n";
    return 1;
  }
  std::string token((std::istreambuf_iterator<char>(in)), {});
  return CmdCheck({"--token", token, "--secret", secret, "--perm", perm});
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  std::string cmd = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i)
    args.emplace_back(argv[i]);
  try {
    if (cmd == "serve")
      return plna::securityd::CmdEnrollServe(args);
    if (cmd == "selfcheck")
      return CmdSelfCheck(args);
    if (cmd == "write-ro-manifest")
      return CmdWriteRoManifest(args);
    if (cmd == "tpm-status")
      return CmdTpmStatus(args);
    if (cmd == "tpm-seal")
      return CmdTpmSeal(args);
    if (cmd == "tpm-unseal")
      return CmdTpmUnseal(args);
    if (cmd == "mint")
      return CmdMint(args);
    if (cmd == "mint-seal")
      return CmdMintSeal(args);
    if (cmd == "check")
      return CmdCheck(args);
    if (cmd == "check-seal")
      return CmdCheckSeal(args);
    if (cmd == "set-owner-pin")
      return CmdSetOwnerPin(args);
    if (cmd == "check-owner-pin")
      return CmdCheckOwnerPin(args);
    if (cmd == "set-recovery")
      return CmdSetRecovery(args);
    if (cmd == "recover-owner")
      return CmdRecoverOwner(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "securityd: " << ex.what() << "\n";
    return 1;
  }
}
