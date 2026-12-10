#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <chrono>

#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/security_epoch.hpp"
#include "plna/manifest/manifest.hpp"

namespace fs = std::filesystem;

namespace {

void Usage() {
  std::cerr
      << "packaged — PLNA package manager\n"
      << "Usage:\n"
      << "  packaged verify <dir> --pubkey <publisher.pub>\n"
      << "  packaged install <dir> --pubkey <publisher.pub> --root <sysroot>\n"
      << "  packaged remove <package> --root <sysroot>\n"
      << "  packaged list --root <sysroot>\n"
      << "  packaged inspect <pkg> --root <sysroot>\n";
}

std::string ReadText(const fs::path& p) {
  std::ifstream in(p);
  if (!in) {
    throw std::runtime_error("cannot read " + p.string());
  }
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

bool VerifyPackageDir(const fs::path& dir, const fs::path& pubkey_path,
                      plna::manifest::Manifest* out_m = nullptr) {
  std::vector<uint8_t> pubkey;
  if (!plna::crypto::LoadPublicKeyRaw(pubkey_path.string(), pubkey)) {
    std::cerr << "error: invalid public key (need 32 raw bytes)\n";
    return false;
  }

  const auto manifest_path = dir / "manifest.json";
  const auto manifest_sig = dir / "manifest.json.sig";
  const auto content_path = dir / "content.sqfs";
  const auto content_sig = dir / "content.sqfs.sig";

  for (const auto& p : {manifest_path, manifest_sig, content_path, content_sig}) {
    if (!fs::exists(p)) {
      std::cerr << "error: missing " << p << "\n";
      return false;
    }
  }

  if (!plna::crypto::VerifyFileDetached(manifest_path.string(),
                                        manifest_sig.string(), pubkey)) {
    std::cerr << "error: manifest signature invalid\n";
    return false;
  }
  if (!plna::crypto::VerifyFileDetached(content_path.string(),
                                        content_sig.string(), pubkey)) {
    std::cerr << "error: content signature invalid\n";
    return false;
  }

  auto m = plna::manifest::Parse(ReadText(manifest_path));
  auto errs = plna::manifest::Validate(m);
  if (!errs.empty()) {
    for (const auto& e : errs) {
      std::cerr << "manifest: " << e.field << ": " << e.message << "\n";
    }
    return false;
  }

  const auto actual = plna::crypto::Sha512HexFile(content_path.string());
  const auto expected = plna::manifest::ContentHashHex(m);
  if (!plna::crypto::SecureEqual(actual, expected)) {
    std::cerr << "error: content hash mismatch\n"
              << "  expected: " << expected << "\n"
              << "  actual:   " << actual << "\n";
    return false;
  }

  std::cout << "OK  " << m.package << "  v" << m.version
            << "  (" << m.runtime << ")\n";
  if (out_m) {
    *out_m = std::move(m);
  }
  return true;
}

int CmdVerify(const std::vector<std::string>& args) {
  fs::path dir;
  fs::path pubkey;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--pubkey" && i + 1 < args.size()) {
      pubkey = args[++i];
    } else if (dir.empty()) {
      dir = args[i];
    }
  }
  if (dir.empty() || pubkey.empty()) {
    Usage();
    return 2;
  }
  return VerifyPackageDir(dir, pubkey) ? 0 : 1;
}

int CmdInstall(const std::vector<std::string>& args) {
  fs::path dir;
  fs::path pubkey;
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--pubkey" && i + 1 < args.size()) {
      pubkey = args[++i];
    } else if (args[i] == "--root" && i + 1 < args.size()) {
      root = args[++i];
    } else if (dir.empty()) {
      dir = args[i];
    }
  }
  if (dir.empty() || pubkey.empty()) {
    Usage();
    return 2;
  }

  plna::manifest::Manifest m;
  if (!VerifyPackageDir(dir, pubkey, &m)) {
    return 1;
  }

  // ADR-013: pinned abi must match this device. Deny before any disk write.
  const auto host_abi = plna::manifest::HostAbi();
  if (!plna::manifest::AbiAllowsInstall(m.abi, host_abi)) {
    std::cerr << "DENIED: ABI mismatch"
              << " package=" << (m.abi ? *m.abi : std::string{"unset"})
              << " host=" << (host_abi ? *host_abi : std::string{"unknown"})
              << "\n";
    return 1;
  }

  // Anti-rollback: raise watermark BEFORE mutating install state (fail closed).
  // If later steps fail, watermark stays high — older packages stay denied.
  {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    const auto er = plna::harden::CheckPackageSecurityEpoch(
        root, m.package, m.min_security_epoch);
    if (!er.ok) {
      std::cerr << er.error << " (have watermark=" << er.watermark
                << " package_epoch=" << m.min_security_epoch << ")\n";
      return 1;
    }
    const auto rr = plna::harden::RaisePackageSecurityEpoch(
        root, m.package, m.min_security_epoch, now);
    if (!rr.ok) {
      std::cerr << rr.error << "\n";
      return 1;
    }
  }

  const auto images = root / "data" / "app-images";
  const auto apps_data = root / "data" / "apps" / m.package;
  const auto apps_mount = root / "apps" / m.package;
  const auto registry = root / "data" / "system" / "packages";

  fs::create_directories(images);
  fs::create_directories(apps_data);
  fs::create_directories(apps_mount);
  fs::create_directories(registry);

  const auto image_dst = images / (m.package + ".sqfs");
  fs::copy_file(dir / "content.sqfs", image_dst,
                fs::copy_options::overwrite_existing);
  fs::copy_file(dir / "manifest.json", registry / (m.package + ".json"),
                fs::copy_options::overwrite_existing);

  // Host scaffold: extract SquashFS to apps/<pkg>/rootfs (device: loop-mount).
  const auto rootfs = apps_mount / "rootfs";
  fs::remove_all(rootfs);
  fs::create_directories(rootfs);
  {
    const pid_t pid = ::fork();
    if (pid < 0) {
      std::cerr << "error: fork for unsquashfs failed\n";
      return 1;
    }
    if (pid == 0) {
      std::string out = rootfs.string();
      std::string img = image_dst.string();
      // Avoid shell metacharacters — exec argv only.
      int fd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
      if (fd >= 0) {
        ::dup2(fd, STDOUT_FILENO);
        ::dup2(fd, STDERR_FILENO);
        ::close(fd);
      }
      char* argv[] = {const_cast<char*>("unsquashfs"),
                      const_cast<char*>("-f"),
                      const_cast<char*>("-d"),
                      out.data(),
                      img.data(),
                      nullptr};
      ::execvp(argv[0], argv);
      _exit(127);
    }
    int st = 0;
    if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
      std::cerr << "error: unsquashfs failed\n";
      return 1;
    }
  }

  std::ofstream marker(apps_mount / ".plna_image");
  marker << image_dst.string() << "\n";

  std::cout << "installed " << m.package << " -> " << image_dst << "\n"
            << "extracted rootfs -> " << rootfs << "\n";
  return 0;
}

int CmdInspect(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  std::string package;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) root = args[++i];
    else if (package.empty()) package = args[i];
  }
  if (package.empty()) {
    Usage();
    return 2;
  }
  const auto image = root / "data" / "app-images" / (package + ".sqfs");
  if (!fs::exists(image)) {
    std::cerr << "package image not found\n";
    return 1;
  }
  const std::string cmd = "unsquashfs -ll " + image.string();
  return std::system(cmd.c_str()) == 0 ? 0 : 1;
}

int CmdRemove(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  std::string package;
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) root = args[++i];
    else if (package.empty()) package = args[i];
  }
  if (package.empty() || package.find('/') != std::string::npos ||
      package.find("..") != std::string::npos) {
    Usage();
    return 2;
  }
  std::error_code ec;
  fs::remove(root / "data" / "app-images" / (package + ".sqfs"), ec);
  fs::remove(root / "data" / "system" / "packages" / (package + ".json"), ec);
  fs::remove_all(root / "apps" / package, ec);
  fs::remove_all(root / "data" / "apps" / package, ec);
  std::cout << "removed " << package << "\n";
  return 0;
}

int CmdList(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) {
      root = args[++i];
    }
  }
  const auto registry = root / "data" / "system" / "packages";
  if (!fs::exists(registry)) {
    std::cout << "(no packages)\n";
    return 0;
  }
  for (const auto& e : fs::directory_iterator(registry)) {
    if (e.path().extension() == ".json") {
      auto m = plna::manifest::Parse(ReadText(e.path()));
      std::cout << m.package << "\t" << m.version << "\t" << m.mac_type << "\n";
    }
  }
  return 0;
}

}

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  std::string cmd = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }
  try {
    if (cmd == "verify") return CmdVerify(args);
    if (cmd == "install") return CmdInstall(args);
    if (cmd == "remove") return CmdRemove(args);
    if (cmd == "list") return CmdList(args);
    if (cmd == "inspect") return CmdInspect(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "fatal: " << ex.what() << "\n";
    return 1;
  }
}
