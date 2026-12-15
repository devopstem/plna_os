#pragma once

#include <filesystem>
#include <string>

namespace plna::harden {

// Create `{hub_store}/tls/hub.crt` + `hub.key` when both absent (O_NOFOLLOW|O_EXCL).
// Keeps an existing complete pair (no silent rotate — terminals may pin DER).
// Partial pair / symlink plant → DENIED. CN/SAN DNS: plna-hub (matches plna-stored).
bool EnsureHubTls(const std::filesystem::path& hub_store, std::string* error);

// SHA-256 hex (lowercase) of hub.crt leaf DER. Requires a regular PEM cert.
bool HubTlsPinSha256Hex(const std::filesystem::path& hub_store,
                        std::string* pin_hex,
                        std::string* error);

}  // namespace plna::harden
