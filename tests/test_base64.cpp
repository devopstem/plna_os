#include <cassert>
#include <iostream>
#include <string>
#include <vector>

#include "plna/crypto/base64.hpp"

int main() {
  const std::string msg = "plna-os";
  std::vector<uint8_t> bytes(msg.begin(), msg.end());
  const auto enc = plna::crypto::Base64Encode(bytes);
  const auto dec = plna::crypto::Base64Decode(enc);
  assert(std::string(dec.begin(), dec.end()) == msg);
  std::cout << "test_base64 OK\n";
  return 0;
}
