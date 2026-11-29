#include <cassert>
#include <iostream>
#include <string>
#include <vector>

#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"

int main() {
  const std::string msg = "plna-os";
  auto bytes = std::vector<uint8_t>(msg.begin(), msg.end());
  auto hex = plna::crypto::Sha512Hex(bytes);
  assert(hex.size() == 128);

  auto kp = plna::crypto::GenerateEd25519KeyPair();
  assert(kp.public_key.size() == 32);
  assert(kp.private_key.size() == 32);

  auto sig = plna::crypto::SignEd25519(bytes, kp.private_key);
  assert(sig.size() == 64);
  assert(plna::crypto::VerifyEd25519(bytes, sig, kp.public_key));

  bytes[0] ^= 0x01;
  assert(!plna::crypto::VerifyEd25519(bytes, sig, kp.public_key));

  std::cout << "test_crypto OK\n";
  return 0;
}
