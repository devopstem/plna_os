#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace plna::crypto {

struct Ed25519KeyPair {
  std::vector<uint8_t> public_key;   // 32 bytes
  std::vector<uint8_t> private_key;  // 32 bytes seed (OpenSSL raw)
};

Ed25519KeyPair GenerateEd25519KeyPair();

// Derive 32-byte public key from a 32-byte Ed25519 seed. Fail closed on size.
bool PublicKeyFromSeed(std::span<const uint8_t> private_seed32, std::vector<uint8_t>& out32);

bool WriteKeyPairPem(const Ed25519KeyPair& kp,
                     std::string_view priv_path,
                     std::string_view pub_path);

bool LoadPublicKeyRaw(std::string_view path, std::vector<uint8_t>& out32);
bool LoadPrivateKeyRaw(std::string_view path, std::vector<uint8_t>& out32);

// Detached signature over message bytes (Ed25519, 64 bytes).
std::vector<uint8_t> SignEd25519(std::span<const uint8_t> message,
                                 std::span<const uint8_t> private_seed32);

bool VerifyEd25519(std::span<const uint8_t> message,
                   std::span<const uint8_t> signature64,
                   std::span<const uint8_t> public_key32);

bool SignFileDetached(std::string_view file_path,
                      std::string_view sig_path,
                      std::span<const uint8_t> private_seed32);

bool VerifyFileDetached(std::string_view file_path,
                        std::string_view sig_path,
                        std::span<const uint8_t> public_key32);

}  // namespace plna::crypto
