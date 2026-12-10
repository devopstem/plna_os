#include "plna/ipc/frame.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <unistd.h>
#include <vector>

namespace plna::ipc {
namespace {

bool WriteAll(int fd, const void* data, std::size_t len) {
  const auto* p = static_cast<const uint8_t*>(data);
  std::size_t off = 0;
  while (off < len) {
    const ssize_t n = ::write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    if (n == 0)
      return false;
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool ReadAll(int fd, void* data, std::size_t len) {
  auto* p = static_cast<uint8_t*>(data);
  std::size_t off = 0;
  while (off < len) {
    const ssize_t n = ::read(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    if (n == 0)
      return false;
    off += static_cast<std::size_t>(n);
  }
  return true;
}

}  // namespace

bool WriteFrame(int fd, std::string_view payload) {
  if (payload.size() > 0xffffffffu)
    return false;
  const uint32_t be = htonl(static_cast<uint32_t>(payload.size()));
  if (!WriteAll(fd, &be, sizeof(be)))
    return false;
  return WriteAll(fd, payload.data(), payload.size());
}

bool ReadFrame(int fd, std::string& payload, std::size_t max_bytes) {
  uint32_t be = 0;
  if (!ReadAll(fd, &be, sizeof(be)))
    return false;
  const uint32_t len = ntohl(be);
  if (len > max_bytes)
    return false;
  payload.assign(len, '\0');
  if (len == 0)
    return true;
  return ReadAll(fd, payload.data(), len);
}

}  // namespace plna::ipc
