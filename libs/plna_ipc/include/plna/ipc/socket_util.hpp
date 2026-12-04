#pragma once

#include <string>
#include <string_view>

namespace plna::ipc {

// Returns listening fd, or -1 on error.
int ListenUnix(std::string_view path);

// Returns connected fd, or -1 on error.
int ConnectUnix(std::string_view path);

void CloseFd(int fd);

// After accept: same-UID peer whose /proc/<pid>/exe canonical path is an
// allowlisted ipcd or plna-shell binary (PLNA_ROOT / sibling / PLNA_*_BIN).
// Or PLNA_ALLOW_BROKER_DIRECT=1 (tests/dev only — never default-on).
// Fail closed otherwise. Does not trust /proc/comm or basename alone.
bool AcceptBrokerPeer(int client_fd);

}
