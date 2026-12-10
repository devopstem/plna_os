#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace plna::crypto {

std::string Base64Encode(std::span<const uint8_t> data);
std::vector<uint8_t> Base64Decode(std::string_view text);

}  // namespace plna::crypto
