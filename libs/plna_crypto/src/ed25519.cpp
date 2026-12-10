#include "plna/crypto/ed25519.hpp"

#include <fstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdexcept>
#include <vector>

namespace plna::crypto {
namespace {

std::vector<uint8_t> ReadAll(std::string_view path) {
  std::ifstream in{std::string(path), std::ios::binary};
  if (!in) {
    throw std::runtime_error(std::string("cannot open: ") + std::string(path));
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
}

void WriteAll(std::string_view path, std::span<const uint8_t> data) {
  std::ofstream out{std::string(path), std::ios::binary | std::ios::trunc};
  if (!out) {
    throw std::runtime_error(std::string("cannot write: ") + std::string(path));
  }
  out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

EVP_PKEY* PkeyFromSeed(std::span<const uint8_t> seed32) {
  if (seed32.size() != 32) {
    throw std::invalid_argument("Ed25519 seed must be 32 bytes");
  }
  EVP_PKEY* pkey =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed32.data(), seed32.size());
  if (!pkey) {
    throw std::runtime_error("EVP_PKEY_new_raw_private_key failed");
  }
  return pkey;
}

EVP_PKEY* PkeyFromPub(std::span<const uint8_t> pub32) {
  if (pub32.size() != 32) {
    throw std::invalid_argument("Ed25519 public key must be 32 bytes");
  }
  EVP_PKEY* pkey =
      EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub32.data(), pub32.size());
  if (!pkey) {
    throw std::runtime_error("EVP_PKEY_new_raw_public_key failed");
  }
  return pkey;
}

}  // namespace

Ed25519KeyPair GenerateEd25519KeyPair() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
  if (!ctx) {
    throw std::runtime_error("EVP_PKEY_CTX_new_id failed");
  }
  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &pkey) != 1) {
    EVP_PKEY_CTX_free(ctx);
    throw std::runtime_error("Ed25519 keygen failed");
  }
  EVP_PKEY_CTX_free(ctx);

  Ed25519KeyPair kp;
  kp.private_key.resize(32);
  kp.public_key.resize(32);
  size_t priv_len = 32;
  size_t pub_len = 32;
  if (EVP_PKEY_get_raw_private_key(pkey, kp.private_key.data(), &priv_len) != 1 ||
      EVP_PKEY_get_raw_public_key(pkey, kp.public_key.data(), &pub_len) != 1) {
    EVP_PKEY_free(pkey);
    throw std::runtime_error("export raw Ed25519 key failed");
  }
  kp.private_key.resize(priv_len);
  kp.public_key.resize(pub_len);
  EVP_PKEY_free(pkey);
  return kp;
}

bool PublicKeyFromSeed(std::span<const uint8_t> private_seed32, std::vector<uint8_t>& out32) {
  if (private_seed32.size() != 32)
    return false;
  EVP_PKEY* pkey = nullptr;
  try {
    pkey = PkeyFromSeed(private_seed32);
  } catch (...) {
    return false;
  }
  out32.assign(32, 0);
  size_t pub_len = 32;
  const int ok = EVP_PKEY_get_raw_public_key(pkey, out32.data(), &pub_len);
  EVP_PKEY_free(pkey);
  if (ok != 1 || pub_len != 32) {
    out32.clear();
    return false;
  }
  return true;
}

bool WriteKeyPairPem(const Ed25519KeyPair& kp,
                     std::string_view priv_path,
                     std::string_view pub_path) {
  WriteAll(priv_path, kp.private_key);
  WriteAll(pub_path, kp.public_key);
  return true;
}

bool LoadPublicKeyRaw(std::string_view path, std::vector<uint8_t>& out32) {
  out32 = ReadAll(path);
  return out32.size() == 32;
}

bool LoadPrivateKeyRaw(std::string_view path, std::vector<uint8_t>& out32) {
  out32 = ReadAll(path);
  return out32.size() == 32;
}

std::vector<uint8_t> SignEd25519(std::span<const uint8_t> message,
                                 std::span<const uint8_t> private_seed32) {
  EVP_PKEY* pkey = PkeyFromSeed(private_seed32);
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) {
    EVP_PKEY_free(pkey);
    throw std::runtime_error("EVP_MD_CTX_new failed");
  }
  std::vector<uint8_t> sig(64);
  size_t siglen = sig.size();
  const bool ok = EVP_DigestSignInit(md, nullptr, nullptr, nullptr, pkey) == 1 &&
                  EVP_DigestSign(md, sig.data(), &siglen, message.data(), message.size()) == 1;
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  if (!ok) {
    throw std::runtime_error("Ed25519 sign failed");
  }
  sig.resize(siglen);
  return sig;
}

bool VerifyEd25519(std::span<const uint8_t> message,
                   std::span<const uint8_t> signature64,
                   std::span<const uint8_t> public_key32) {
  if (signature64.size() != 64) {
    return false;
  }
  EVP_PKEY* pkey = PkeyFromPub(public_key32);
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) {
    EVP_PKEY_free(pkey);
    return false;
  }
  const int rc =
      EVP_DigestVerifyInit(md, nullptr, nullptr, nullptr, pkey) == 1
          ? EVP_DigestVerify(
                md, signature64.data(), signature64.size(), message.data(), message.size())
          : 0;
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  return rc == 1;
}

bool SignFileDetached(std::string_view file_path,
                      std::string_view sig_path,
                      std::span<const uint8_t> private_seed32) {
  auto data = ReadAll(file_path);
  auto sig = SignEd25519(data, private_seed32);
  WriteAll(sig_path, sig);
  return true;
}

bool VerifyFileDetached(std::string_view file_path,
                        std::string_view sig_path,
                        std::span<const uint8_t> public_key32) {
  auto data = ReadAll(file_path);
  auto sig = ReadAll(sig_path);
  return VerifyEd25519(data, sig, public_key32);
}

}  // namespace plna::crypto
