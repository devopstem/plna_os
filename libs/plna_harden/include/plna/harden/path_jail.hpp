#pragma once

#include <filesystem>

#include <nlohmann/json.hpp>

namespace plna::harden {

// Fail-closed: candidate must resolve under root (no .. escape).
bool PathUnderRoot(const std::filesystem::path& root,
                   const std::filesystem::path& cand);

// Join root/rel into *out only if the result stays under root.
bool JoinUnder(const std::filesystem::path& root,
               const std::filesystem::path& rel, std::filesystem::path* out);

// Atomic write via .tmp + chmod 0600 + rename. Fail closed on any step.
bool WriteJsonAtomic0600(const std::filesystem::path& path,
                         const nlohmann::json& j);

}  // namespace plna::harden
