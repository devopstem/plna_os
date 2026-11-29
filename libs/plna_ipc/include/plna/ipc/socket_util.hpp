#pragma once

#include <string>
#include <string_view>

namespace plna::ipc {

// Returns listening fd, or -1 on error.
int ListenUnix(std::string_view path);

// Returns connected fd, or -1 on error.
int ConnectUnix(std::string_view path);

void CloseFd(int fd);

}  // namespace plna::ipc
