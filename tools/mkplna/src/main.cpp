#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/manifest/manifest.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

void Usage() {
  std::cerr
      << "mkplna — build a signed .plna package directory\n"
      << "Usage:\n"
      << "  mkplna gen-keys --out <dir>\n"
      << "  mkplna build --content <file-or-dir> --manifest <manifest.json.in> "
         "--privkey <key> --out <pkgdir>\n"
      << "\n"
      << "manifest.json.in may omit content_hash; it is filled automatically.\n";
}

std::string ReadText(const fs::path& p) {
  std::ifstream in(p);
  if (!in) throw std::runtime_error("cannot read " + p.string());
  return {std::istreambuf_iterator<char>(in), {}};
}

void WriteText(const fs::path& p, std::string_view text) {
  std::ofstream out(p, std::ios::trunc);
  if (!out) throw std::runtime_error("cannot write " + p.string());
  out << text;
}

void CopyAsSqfsPayload(const fs::path& content, const fs::path& dst_sqfs) {
  if (fs::exists(dst_sqfs)) fs::remove(dst_sqfs);
  if (fs::is_directory(content)) {
    // Real .plna content: SquashFS (zstd).
    const std::string cmd =
        "mksquashfs " + content.string() + " " + dst_sqfs.string() +
        " -comp zstd -noappend -quiet";
    if (std::system(cmd.c_str()) != 0) {
      throw std::runtime_error("mksquashfs failed (is squashfs-tools installed?)");
    }
  } else {
    // Single file → wrap via temp dir.
    const auto tmp = fs::temp_directory_path() / "plna-mkplna-wrap";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "app");
    fs::copy_file(content, tmp / "app" / content.filename());
    const std::string cmd =
        "mksquashfs " + tmp.string() + " " + dst_sqfs.string() +
        " -comp zstd -noappend -quiet";
    const int rc = std::system(cmd.c_str());
    fs::remove_all(tmp);
    if (rc != 0) throw std::runtime_error("mksquashfs failed");
  }
}

int CmdGenKeys(const std::vector<std::string>& args) {
  fs::path out = "keys";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--out" && i + 1 < args.size()) out = args[++i];
  }
  fs::create_directories(out);
  auto kp = plna::crypto::GenerateEd25519KeyPair();
  plna::crypto::WriteKeyPairPem(kp, (out / "publisher.priv").string(),
                                (out / "publisher.pub").string());
  std::cout << "wrote " << (out / "publisher.priv") << " and "
            << (out / "publisher.pub") << "\n";
  return 0;
}

int CmdBuild(const std::vector<std::string>& args) {
  fs::path content;
  fs::path manifest_in;
  fs::path privkey;
  fs::path out = "out.plna";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--content" && i + 1 < args.size()) content = args[++i];
    else if (args[i] == "--manifest" && i + 1 < args.size()) manifest_in = args[++i];
    else if (args[i] == "--privkey" && i + 1 < args.size()) privkey = args[++i];
    else if (args[i] == "--out" && i + 1 < args.size()) out = args[++i];
  }
  if (content.empty() || manifest_in.empty() || privkey.empty()) {
    Usage();
    return 2;
  }

  fs::create_directories(out);
  const auto sqfs = out / "content.sqfs";
  CopyAsSqfsPayload(content, sqfs);

  const auto hash = plna::crypto::Sha512HexFile(sqfs.string());
  json j = json::parse(ReadText(manifest_in));
  j["content_hash"] = std::string("sha512:") + hash;

  // Re-serialize through Manifest for consistent schema.
  auto m = plna::manifest::Parse(j.dump());
  auto errs = plna::manifest::Validate(m);
  if (!errs.empty()) {
    for (const auto& e : errs) {
      std::cerr << e.field << ": " << e.message << "\n";
    }
    return 1;
  }

  const auto manifest_path = out / "manifest.json";
  WriteText(manifest_path, plna::manifest::SerializeCanonical(m));

  std::vector<uint8_t> seed;
  if (!plna::crypto::LoadPrivateKeyRaw(privkey.string(), seed)) {
    std::cerr << "error: private key must be 32 raw bytes\n";
    return 1;
  }

  plna::crypto::SignFileDetached(manifest_path.string(),
                                 (out / "manifest.json.sig").string(), seed);
  plna::crypto::SignFileDetached(sqfs.string(),
                                 (out / "content.sqfs.sig").string(), seed);

  std::cout << "built package dir: " << out << "\n"
            << "  package: " << m.package << "\n"
            << "  hash:    sha512:" << hash.substr(0, 16) << "...\n";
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
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (cmd == "gen-keys") return CmdGenKeys(args);
    if (cmd == "build") return CmdBuild(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "fatal: " << ex.what() << "\n";
    return 1;
  }
}
