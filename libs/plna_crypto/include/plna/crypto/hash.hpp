#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace plna::crypto {

std::vector<uint8_t> Sha512(std::span<const uint8_t> data);
std::string Sha512Hex(std::span<const uint8_t> data);
std::string Sha512HexFile(std::string_view path);

std::vector<uint8_t> FromHex(std::string_view hex);
std::string ToHex(std::span<const uint8_t> bytes);

}  // namespace plna::crypto
