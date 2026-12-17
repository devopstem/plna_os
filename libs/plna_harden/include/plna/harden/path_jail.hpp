#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace plna::harden {

// Fail-closed: candidate must resolve under root (no .. escape).
bool PathUnderRoot(const std::filesystem::path& root, const std::filesystem::path& cand);

// Join root/rel into *out only if the result stays under root.
bool JoinUnder(const std::filesystem::path& root,
               const std::filesystem::path& rel,
               std::filesystem::path* out);

// Read a regular file under root via JoinUnder + openat(O_NOFOLLOW) walk.
// Fail closed on escape, symlink final, or I/O error. If the jailed path is
// absent, returns false and sets *missing (when non-null).
bool ReadFileUnderNoFollow(const std::filesystem::path& root,
                           std::string_view rel_posix,
                           std::string* out,
                           bool* missing = nullptr);

// Atomic write via .tmp + chmod 0600 + rename. Fail closed on any step.
bool WriteJsonAtomic0600(const std::filesystem::path& path, const nlohmann::json& j);

}  // namespace plna::harden
