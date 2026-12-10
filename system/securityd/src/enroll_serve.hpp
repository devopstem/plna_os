#pragma once

#include <string>
#include <vector>

namespace plna::securityd {

// Zero Trust enroll mint/consume broker plane (ADR-011). Seed stays in-process.
int CmdEnrollServe(const std::vector<std::string>& args);

}  // namespace plna::securityd
