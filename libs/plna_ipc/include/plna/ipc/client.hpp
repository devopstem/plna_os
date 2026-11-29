#pragma once

#include <string>
#include <string_view>

#include "plna/ipc/protocol.hpp"

namespace plna::ipc {

class Client {
 public:
  explicit Client(std::string socket_path);

  Response Call(const Request& req);

 private:
  std::string socket_path_;
};

std::string DefaultIpcdSocket(std::string_view root);

}  // namespace plna::ipc
