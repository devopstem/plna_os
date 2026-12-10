#pragma once

#include <string>
#include <string_view>

namespace plna::ipc {

// Create a memfd, write token, seal against further modification.
// Returns fd (>=0) or -1 on error.
int CreateSealedTokenMemfd(std::string_view token, std::string& error);

// Read entire sealed memfd contents.
bool ReadSealedTokenMemfd(int fd, std::string& out, std::string& error);

}  // namespace plna::ipc
