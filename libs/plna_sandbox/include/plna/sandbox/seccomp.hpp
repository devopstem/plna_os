#pragma once

#include <string>
#include <string_view>

namespace plna::sandbox {

// Installs PLNA_STRICT seccomp-BPF filter (kill on violation).
bool ApplySeccompProfile(std::string_view profile, std::string& error);

}  // namespace plna::sandbox
