#include "plna/ipc/client.hpp"

#include <stdexcept>

#include "plna/ipc/frame.hpp"
#include "plna/ipc/socket_util.hpp"

namespace plna::ipc {

Client::Client(std::string socket_path) : socket_path_(std::move(socket_path)) {}

Response Client::Call(const Request& req) {
  const int fd = ConnectUnix(socket_path_);
  if (fd < 0) {
    throw std::runtime_error("connect failed: " + socket_path_);
  }
  if (!WriteFrame(fd, SerializeRequest(req))) {
    CloseFd(fd);
    throw std::runtime_error("write request failed");
  }
  std::string raw;
  if (!ReadFrame(fd, raw)) {
    CloseFd(fd);
    throw std::runtime_error("read response failed");
  }
  CloseFd(fd);
  return ParseResponse(raw);
}

std::string DefaultIpcdSocket(std::string_view root) {
  return std::string(root) + "/run/plna-app-ipc/ipcd.sock";
}

}  // namespace plna::ipc
