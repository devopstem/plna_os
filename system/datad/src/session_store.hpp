#pragma once

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

// Platform PC/seat sessions — NOT per-package app sqlite (Zero Trust / datad).
namespace plna::datad {

constexpr std::int64_t kSessionTtlDefaultSec = 3600;
constexpr std::int64_t kSessionTtlMinSec = 1;
constexpr std::int64_t kSessionTtlMaxSec = 86400;
constexpr std::size_t kSeatIdMaxLen = 64;

bool ValidSeatId(std::string_view seat_id);
std::int64_t ClampSessionTtl(std::int64_t ttl_sec);

struct SessionRecord {
  std::string session_id;
  std::string scope;
  std::string seat_id;
  bool active = false;
  std::int64_t started_at = 0;
  std::int64_t ends_at = 0;
};

nlohmann::json SessionToJson(const SessionRecord& s, std::int64_t now_unix);

struct SessionResult {
  bool ok = false;
  std::string error;
  nlohmann::json body = nlohmann::json::object();
};

// Durable JSON under data/system/sessions/ (platform state, not app DB).
class SessionStore {
 public:
  explicit SessionStore(std::filesystem::path store_dir);

  SessionResult Start(std::string_view scope, std::string_view seat_id,
                      std::int64_t ttl_sec, std::int64_t now_unix);
  SessionResult Get(std::string_view scope, std::string_view seat_id,
                    std::int64_t now_unix);
  SessionResult Stop(std::string_view scope, std::string_view seat_id,
                     std::int64_t now_unix);

 private:
  void LoadLocked();
  void SaveLocked() const;
  void ExpireLocked(std::int64_t now_unix);
  SessionRecord* FindActiveLocked(std::string_view scope,
                                  std::string_view seat_id);

  std::filesystem::path store_dir_;
  std::filesystem::path state_path_;
  mutable std::mutex mu_;
  std::vector<SessionRecord> sessions_;
};

}  // namespace plna::datad
