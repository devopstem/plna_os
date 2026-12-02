#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace plna::crypto {

std::vector<uint8_t> Sha256(std::span<const uint8_t> data);
std::string Sha256Hex(std::span<const uint8_t> data);
std::string Sha256HexFile(std::string_view path);

std::vector<uint8_t> Sha512(std::span<const uint8_t> data);
std::string Sha512Hex(std::span<const uint8_t> data);
std::string Sha512HexFile(std::string_view path);

// Real HMAC-SHA-512 (not length-extendable SHA(secret|msg)).
std::vector<uint8_t> HmacSha512(std::span<const uint8_t> key,
                                std::span<const uint8_t> data);
std::string HmacSha512Hex(std::string_view key, std::string_view data);

// Constant-time compare for equal-length buffers.
bool SecureEqual(std::string_view a, std::string_view b);

std::vector<uint8_t> FromHex(std::string_view hex);
std::string ToHex(std::span<const uint8_t> bytes);

}
