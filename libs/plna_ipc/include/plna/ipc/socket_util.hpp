#pragma once

#include <csignal>
#include <functional>
#include <string>
#include <string_view>

#include "plna/ipc/protocol.hpp"

namespace plna::ipc {

// Returns listening fd, or -1 on error.
int ListenUnix(std::string_view path);

// Returns connected fd, or -1 on error.
int ConnectUnix(std::string_view path);

void CloseFd(int fd);

// After accept: same-UID peer whose /proc/<pid>/exe canonical path is an
// allowlisted ipcd or plna-shell binary (PLNA_ROOT / sibling / PLNA_*_BIN).
// Or PLNA_ALLOW_BROKER_DIRECT set to "1" (tests/dev only — never default-on).
// Fail closed otherwise. Does not trust /proc/comm or basename alone.
bool AcceptBrokerPeer(int client_fd);

// Shared broker hop: peer allowlist + gateway HMAC. On false, *resp is a deny.
bool AuthorizeBrokerClient(int client_fd, const BackendRequest& req, Response* resp);

// Startup gate: scaffold secret denied unless PLNA_DEMO=1. Returns 0 or 2.
int RefuseScaffoldIpcSecret(const char* broker_name);

// accept → authorize → handler → write response. Stops when *stop != 0.
using AuthorizedBrokerHandler = std::function<Response(const BackendRequest& req)>;
void DrainAuthorizedBroker(int listen_fd,
                           volatile std::sig_atomic_t* stop,
                           const AuthorizedBrokerHandler& handler);

}  // namespace plna::ipc
