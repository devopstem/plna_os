#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace plna::ipc {

// Wire framing: [u32 big-endian length][UTF-8 payload]
bool WriteFrame(int fd, std::string_view payload);
bool ReadFrame(int fd, std::string& payload, std::size_t max_bytes = 1 << 20);

}  // namespace plna::ipc
