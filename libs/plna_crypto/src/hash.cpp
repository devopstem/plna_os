#include "plna/crypto/hash.hpp"

#include <fstream>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sstream>
#include <stdexcept>

namespace plna::crypto {
namespace {

std::vector<uint8_t> Digest(std::span<const uint8_t> data, const EVP_MD* md) {
  std::vector<uint8_t> out(EVP_MD_size(md));
  unsigned int len = 0;
  if (EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr) != 1) {
    throw std::runtime_error("EVP_Digest failed");
  }
  out.resize(len);
  return out;
}

}  // namespace

std::vector<uint8_t> Sha256(std::span<const uint8_t> data) {
  return Digest(data, EVP_sha256());
}

std::vector<uint8_t> Sha512(std::span<const uint8_t> data) {
  return Digest(data, EVP_sha512());
}

std::string ToHex(std::span<const uint8_t> bytes) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (auto b : bytes) {
    oss << std::setw(2) << static_cast<unsigned>(b);
  }
  return oss.str();
}

std::string Sha256Hex(std::span<const uint8_t> data) {
  return ToHex(Sha256(data));
}

std::string Sha256HexFile(std::string_view path) {
  std::ifstream in{std::string(path), std::ios::binary};
  if (!in) {
    throw std::runtime_error(std::string("cannot open: ") + std::string(path));
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return Sha256Hex(buf);
}

std::vector<uint8_t> FromHex(std::string_view hex) {
  if (hex.size() % 2 != 0) {
    throw std::invalid_argument("hex length must be even");
  }
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9')
      return c - '0';
    if (c >= 'a' && c <= 'f')
      return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
      return c - 'A' + 10;
    throw std::invalid_argument("invalid hex digit");
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
  }
  return out;
}

std::string Sha512Hex(std::span<const uint8_t> data) {
  return ToHex(Sha512(data));
}

std::string Sha512HexFile(std::string_view path) {
  std::ifstream in{std::string(path), std::ios::binary};
  if (!in) {
    throw std::runtime_error(std::string("cannot open: ") + std::string(path));
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return Sha512Hex(buf);
}

std::vector<uint8_t> HmacSha512(std::span<const uint8_t> key, std::span<const uint8_t> data) {
  std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
  unsigned int len = 0;
  if (HMAC(EVP_sha512(),
           key.data(),
           static_cast<int>(key.size()),
           data.data(),
           data.size(),
           out.data(),
           &len) == nullptr) {
    throw std::runtime_error("HMAC-SHA512 failed");
  }
  out.resize(len);
  return out;
}

std::string HmacSha512Hex(std::string_view key, std::string_view data) {
  const auto* k = reinterpret_cast<const uint8_t*>(key.data());
  const auto* d = reinterpret_cast<const uint8_t*>(data.data());
  return ToHex(HmacSha512(std::span<const uint8_t>(k, key.size()),
                          std::span<const uint8_t>(d, data.size())));
}

bool SecureEqual(std::string_view a, std::string_view b) {
  if (a.size() != b.size())
    return false;
  unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
  }
  return diff == 0;
}

}  // namespace plna::crypto
