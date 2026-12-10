#pragma once

#include <string>
#include <string_view>

namespace plna::sandbox {

// Installs PLNA_STRICT: a hard seccomp-BPF denylist (kill on violation)
// plus syscall-argument filters. Not a permanent default-allow policy —
// device images may later replace it with a full syscall allowlist.
bool ApplySeccompProfile(std::string_view profile, std::string& error);

}  // namespace plna::sandbox
