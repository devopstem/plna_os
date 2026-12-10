#include "plna/harden/tpm.hpp"

#include <filesystem>
#include <fstream>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <vector>

#include "plna/harden/tpm_hw.hpp"

namespace fs = std::filesystem;

namespace plna::harden {
namespace {

constexpr char kStubMagic[] = "PLNATPM1";
constexpr char kHwMagic[] = "PLNATPM2";
constexpr int kKeyLen = 32;
constexpr int kIvLen = 12;
constexpr int kTagLen = 16;

bool TpmDevicePresent() {
  return fs::exists("/dev/tpmrm0") || fs::exists("/dev/tpm0");
}

fs::path SealPath(const std::string& root, const std::string& name) {
  return fs::path(root) / "security" / "attest" / (name + ".seal");
}

fs::path StubKeyPath(const std::string& root) {
  return fs::path(root) / "security" / "attest" / "tpm_stub.key";
}

std::vector<std::uint8_t> LoadOrCreateStubKey(const std::string& root, std::string& error) {
  const auto path = StubKeyPath(root);
  fs::create_directories(path.parent_path());
  if (fs::exists(path)) {
    std::ifstream in(path, std::ios::binary);
    std::vector<std::uint8_t> key((std::istreambuf_iterator<char>(in)), {});
    if (key.size() != static_cast<size_t>(kKeyLen)) {
      error = "corrupt tpm_stub.key";
      return {};
    }
    return key;
  }
  std::vector<std::uint8_t> key(kKeyLen);
  if (RAND_bytes(key.data(), kKeyLen) != 1) {
    error = "RAND_bytes failed";
    return {};
  }
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(key.data()), static_cast<std::streamsize>(key.size()));
  fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
  return key;
}

bool StubSeal(const std::string& root,
              const std::string& name,
              const std::vector<std::uint8_t>& plaintext,
              std::string& error) {
  auto key = LoadOrCreateStubKey(root, error);
  if (key.empty())
    return false;

  std::uint8_t iv[kIvLen];
  if (RAND_bytes(iv, kIvLen) != 1) {
    error = "iv RAND_bytes failed";
    return false;
  }

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    error = "EVP_CIPHER_CTX_new failed";
    return false;
  }
  std::vector<std::uint8_t> ciphertext(plaintext.size());
  std::uint8_t tag[kTagLen];
  int len = 0;
  int out_len = 0;
  bool ok = false;
  do {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv) != 1)
      break;
    if (!ciphertext.empty()) {
      if (EVP_EncryptUpdate(
              ctx, ciphertext.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) !=
          1)
        break;
      out_len = len;
    }
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len, &len) != 1)
      break;
    out_len += len;
    ciphertext.resize(static_cast<size_t>(out_len));
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, kTagLen, tag) != 1)
      break;
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    error = "AES-GCM encrypt failed";
    return false;
  }

  const auto path = SealPath(root, name);
  fs::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(kStubMagic, 8);
  out.write(reinterpret_cast<const char*>(iv), kIvLen);
  out.write(reinterpret_cast<const char*>(tag), kTagLen);
  const std::uint32_t n = static_cast<std::uint32_t>(ciphertext.size());
  out.write(reinterpret_cast<const char*>(&n), 4);
  if (!ciphertext.empty()) {
    out.write(reinterpret_cast<const char*>(ciphertext.data()),
              static_cast<std::streamsize>(ciphertext.size()));
  }
  fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
  return true;
}

bool StubUnseal(const std::string& root,
                const std::string& name,
                std::vector<std::uint8_t>& plaintext,
                std::string& error) {
  const auto path = SealPath(root, name);
  if (!fs::exists(path)) {
    error = "seal not found";
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  char magic[8];
  in.read(magic, 8);
  if (std::string(magic, 8) != kStubMagic) {
    error = "bad seal magic";
    return false;
  }
  std::uint8_t iv[kIvLen];
  std::uint8_t tag[kTagLen];
  std::uint32_t n = 0;
  in.read(reinterpret_cast<char*>(iv), kIvLen);
  in.read(reinterpret_cast<char*>(tag), kTagLen);
  in.read(reinterpret_cast<char*>(&n), 4);
  std::vector<std::uint8_t> ciphertext(n);
  if (n > 0) {
    in.read(reinterpret_cast<char*>(ciphertext.data()), n);
  }

  auto key = LoadOrCreateStubKey(root, error);
  if (key.empty())
    return false;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    error = "EVP_CIPHER_CTX_new failed";
    return false;
  }
  plaintext.assign(n, 0);
  int len = 0;
  int out_len = 0;
  bool ok = false;
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv) != 1)
      break;
    if (n > 0) {
      if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), static_cast<int>(n)) !=
          1)
        break;
      out_len = len;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, kTagLen, tag) != 1)
      break;
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len, &len) != 1) {
      error = "GCM auth failed — seal tampered or wrong key";
      break;
    }
    out_len += len;
    plaintext.resize(static_cast<size_t>(out_len));
    ok = true;
  } while (false);
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    // Never leave unauthenticated plaintext in the caller buffer.
    if (!plaintext.empty()) {
      OPENSSL_cleanse(plaintext.data(), plaintext.size());
      plaintext.clear();
    }
    if (error.empty())
      error = "AES-GCM decrypt failed";
  }
  return ok;
}

}  // namespace

std::string TpmModeName(TpmMode m) {
  switch (m) {
    case TpmMode::Hardware:
      return "hardware";
    case TpmMode::Degraded:
      return "degraded";
    case TpmMode::SoftwareStub:
      return "software-stub";
    default:
      return "absent";
  }
}

std::string TrustLevelName(TrustLevel t) {
  switch (t) {
    case TrustLevel::HwRoot:
      return "HW-ROOT";
    case TrustLevel::Degraded:
      return "DEGRADED";
    default:
      return "NO-HW-ROOT";
  }
}

TrustLevel TrustLevelFromMode(TpmMode m) {
  switch (m) {
    case TpmMode::Hardware:
      return TrustLevel::HwRoot;
    case TpmMode::Degraded:
      return TrustLevel::Degraded;
    default:
      return TrustLevel::NoHwRoot;
  }
}

std::string ProbeTrustLevelName(const std::string& root) {
  return TrustLevelName(ProbeTpm(root).trust_level);
}

TpmStatus ProbeTpm(const std::string& root) {
  (void)root;
  TpmStatus st;
#if defined(PLNA_HAVE_TPM2_TSS)
  st.tss_linked = true;
#else
  st.tss_linked = false;
#endif
  st.seal_supported = true;

  if (!TpmDevicePresent()) {
    st.mode = TpmMode::SoftwareStub;
    st.trust_level = TrustLevel::NoHwRoot;
    st.hardware_seal = false;
    st.detail = "no /dev/tpm* — software seal stub only (NO-HW-ROOT; not a TPM quote)";
    return st;
  }

  if (TpmHwAvailable()) {
    st.mode = TpmMode::Hardware;
    st.trust_level = TrustLevel::HwRoot;
    st.hardware_seal = true;
    st.tss_linked = true;
    st.detail = "TPM2 NV seal via tpm2-tss (HW-ROOT)";
    return st;
  }

  st.mode = TpmMode::Degraded;
  st.trust_level = TrustLevel::Degraded;
  st.hardware_seal = false;
  st.detail =
      "/dev/tpm* present but TPM2 seal unavailable — DEGRADED (stub used; "
      "not HW-ROOT)";
  return st;
}

bool TpmSeal(const std::string& root,
             const std::string& name,
             const std::vector<std::uint8_t>& plaintext,
             std::string& error) {
  if (name.empty() || name.find('/') != std::string::npos || name.find("..") != std::string::npos) {
    error = "invalid seal name";
    return false;
  }
  const auto st = ProbeTpm(root);
  if (st.hardware_seal) {
    if (TpmHwSeal(root, name, plaintext, error))
      return true;
    // Fail closed for site-hub: never silently stub a claimed HW seal.
    if (name == "site-hub")
      return false;
    error.clear();
  }
  return StubSeal(root, name, plaintext, error);
}

bool TpmUnseal(const std::string& root,
               const std::string& name,
               std::vector<std::uint8_t>& plaintext,
               std::string& error) {
  const auto path = SealPath(root, name);
  if (!fs::exists(path)) {
    error = "seal not found";
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  char magic[8] = {};
  in.read(magic, 8);
  in.close();
  const std::string m(magic, 8);
  if (m == kHwMagic) {
    return TpmHwUnseal(root, name, plaintext, error);
  }
  if (m == kStubMagic) {
    return StubUnseal(root, name, plaintext, error);
  }
  error = "unknown seal magic";
  return false;
}

}  // namespace plna::harden
