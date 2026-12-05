#pragma once

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>

#include <unistd.h>

namespace plna::test {

// Private 0700 dir via mkdtemp under CWD (never world-writable /tmp).
inline std::filesystem::path MakePrivateTmpDir(const char* prefix) {
  const std::string leaf =
      std::string(prefix && prefix[0] ? prefix : "plna-test") + "-XXXXXX";
  std::string tmpl = (std::filesystem::current_path() / leaf).string();
  if (::mkdtemp(tmpl.data()) == nullptr) {
    throw std::runtime_error("mkdtemp failed");
  }
  return std::filesystem::path(tmpl);
}

struct PrivateTmpDir {
  std::filesystem::path path;
  explicit PrivateTmpDir(const char* prefix) : path(MakePrivateTmpDir(prefix)) {}
  ~PrivateTmpDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  PrivateTmpDir(const PrivateTmpDir&) = delete;
  PrivateTmpDir& operator=(const PrivateTmpDir&) = delete;
};

}  // namespace plna::test
