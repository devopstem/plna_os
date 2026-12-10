#include "session_store.hpp"

#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace plna::datad {
namespace {

std::string MakeSessionId(std::string_view scope,
                          std::string_view seat_id,
                          std::int64_t started_at) {
  std::ostringstream oss;
  oss << scope << ':' << seat_id << ':' << started_at;
  return oss.str();
}

}  // namespace

bool ValidSeatId(std::string_view seat_id) {
  if (seat_id.empty() || seat_id.size() > kSeatIdMaxLen)
    return false;
  for (unsigned char c : seat_id) {
    if (std::isalnum(c) || c == '_' || c == '-' || c == '.')
      continue;
    return false;
  }
  return true;
}

std::int64_t ClampSessionTtl(std::int64_t ttl_sec) {
  if (ttl_sec < kSessionTtlMinSec)
    return kSessionTtlMinSec;
  if (ttl_sec > kSessionTtlMaxSec)
    return kSessionTtlMaxSec;
  return ttl_sec;
}

nlohmann::json SessionToJson(const SessionRecord& s, std::int64_t now_unix) {
  std::int64_t remaining = 0;
  if (s.active && s.ends_at > now_unix) {
    remaining = s.ends_at - now_unix;
  }
  return nlohmann::json{{"session_id", s.session_id},
                        {"scope", s.scope},
                        {"seat_id", s.seat_id},
                        {"active", s.active},
                        {"started_at", s.started_at},
                        {"ends_at", s.ends_at},
                        {"remaining_sec", remaining}};
}

SessionStore::SessionStore(std::filesystem::path store_dir)
    : store_dir_(std::move(store_dir)), state_path_(store_dir_ / "state.json") {
  std::filesystem::create_directories(store_dir_);
  std::lock_guard lock(mu_);
  LoadLocked();
}

void SessionStore::LoadLocked() {
  sessions_.clear();
  std::error_code ec;
  if (!std::filesystem::is_regular_file(state_path_, ec))
    return;
  std::ifstream in(state_path_);
  if (!in)
    return;
  try {
    const auto j = nlohmann::json::parse(in);
    if (!j.is_array())
      return;
    for (const auto& item : j) {
      if (!item.is_object())
        continue;
      SessionRecord r;
      r.session_id = item.value("session_id", "");
      r.scope = item.value("scope", "");
      r.seat_id = item.value("seat_id", "");
      r.active = item.value("active", false);
      r.started_at = item.value("started_at", static_cast<std::int64_t>(0));
      r.ends_at = item.value("ends_at", static_cast<std::int64_t>(0));
      if (r.scope.empty() || r.seat_id.empty())
        continue;
      sessions_.push_back(std::move(r));
    }
  } catch (...) {
    sessions_.clear();
  }
}

void SessionStore::SaveLocked() const {
  std::filesystem::create_directories(store_dir_);
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& s : sessions_) {
    arr.push_back({{"session_id", s.session_id},
                   {"scope", s.scope},
                   {"seat_id", s.seat_id},
                   {"active", s.active},
                   {"started_at", s.started_at},
                   {"ends_at", s.ends_at}});
  }
  const auto tmp = state_path_.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) {
      throw std::runtime_error("cannot write session state");
    }
    out << arr.dump(2);
  }
  std::filesystem::rename(tmp, state_path_);
}

void SessionStore::ExpireLocked(std::int64_t now_unix) {
  for (auto& s : sessions_) {
    if (s.active && s.ends_at <= now_unix) {
      s.active = false;
    }
  }
}

SessionRecord* SessionStore::FindActiveLocked(std::string_view scope, std::string_view seat_id) {
  for (auto& s : sessions_) {
    if (s.active && s.scope == scope && s.seat_id == seat_id)
      return &s;
  }
  return nullptr;
}

SessionResult SessionStore::Start(std::string_view scope,
                                  std::string_view seat_id,
                                  std::int64_t ttl_sec,
                                  std::int64_t now_unix) {
  SessionResult r;
  if (scope.empty()) {
    r.error = "DENIED: scope required";
    return r;
  }
  if (!ValidSeatId(seat_id)) {
    r.error = "DENIED: invalid seat_id";
    return r;
  }
  const std::int64_t ttl = ClampSessionTtl(ttl_sec > 0 ? ttl_sec : kSessionTtlDefaultSec);

  std::lock_guard lock(mu_);
  ExpireLocked(now_unix);
  if (FindActiveLocked(scope, seat_id)) {
    r.error = "DENIED: seat already has an active session";
    return r;
  }

  SessionRecord s;
  s.scope = std::string(scope);
  s.seat_id = std::string(seat_id);
  s.active = true;
  s.started_at = now_unix;
  s.ends_at = now_unix + ttl;
  s.session_id = MakeSessionId(s.scope, s.seat_id, s.started_at);
  sessions_.push_back(s);
  try {
    SaveLocked();
  } catch (const std::exception& ex) {
    sessions_.pop_back();
    r.error = ex.what();
    return r;
  }
  r.ok = true;
  r.body = SessionToJson(s, now_unix);
  return r;
}

SessionResult SessionStore::Get(std::string_view scope,
                                std::string_view seat_id,
                                std::int64_t now_unix) {
  SessionResult r;
  if (scope.empty()) {
    r.error = "DENIED: scope required";
    return r;
  }
  if (!seat_id.empty() && !ValidSeatId(seat_id)) {
    r.error = "DENIED: invalid seat_id";
    return r;
  }

  std::lock_guard lock(mu_);
  ExpireLocked(now_unix);
  try {
    SaveLocked();
  } catch (...) {
    // Read path still returns in-memory view if persist of expiry fails.
  }

  if (!seat_id.empty()) {
    const SessionRecord* best = nullptr;
    for (const auto& s : sessions_) {
      if (s.scope != scope || s.seat_id != seat_id)
        continue;
      if (!best || s.started_at > best->started_at)
        best = &s;
    }
    if (!best) {
      r.ok = true;
      r.body = {{"session_id", ""},
                {"scope", std::string(scope)},
                {"seat_id", std::string(seat_id)},
                {"active", false},
                {"started_at", 0},
                {"ends_at", 0},
                {"remaining_sec", 0}};
      return r;
    }
    r.ok = true;
    r.body = SessionToJson(*best, now_unix);
    return r;
  }

  nlohmann::json arr = nlohmann::json::array();
  for (const auto& s : sessions_) {
    if (s.scope == scope)
      arr.push_back(SessionToJson(s, now_unix));
  }
  r.ok = true;
  r.body = {{"scope", std::string(scope)}, {"sessions", arr}};
  return r;
}

SessionResult SessionStore::Stop(std::string_view scope,
                                 std::string_view seat_id,
                                 std::int64_t now_unix) {
  SessionResult r;
  if (scope.empty()) {
    r.error = "DENIED: scope required";
    return r;
  }
  if (!ValidSeatId(seat_id)) {
    r.error = "DENIED: invalid seat_id";
    return r;
  }

  std::lock_guard lock(mu_);
  ExpireLocked(now_unix);

  SessionRecord* active = FindActiveLocked(scope, seat_id);
  if (active) {
    const bool was_active = active->active;
    const std::int64_t prev_ends = active->ends_at;
    active->active = false;
    if (active->ends_at > now_unix)
      active->ends_at = now_unix;
    try {
      SaveLocked();
    } catch (const std::exception& ex) {
      active->active = was_active;
      active->ends_at = prev_ends;
      r.error = ex.what();
      return r;
    }
    r.ok = true;
    r.body = SessionToJson(*active, now_unix);
    return r;
  }

  // Idempotent: already stopped / missing → ok inactive snapshot.
  const SessionRecord* best = nullptr;
  for (const auto& s : sessions_) {
    if (s.scope != scope || s.seat_id != seat_id)
      continue;
    if (!best || s.started_at > best->started_at)
      best = &s;
  }
  r.ok = true;
  if (best) {
    r.body = SessionToJson(*best, now_unix);
  } else {
    r.body = {{"session_id", ""},
              {"scope", std::string(scope)},
              {"seat_id", std::string(seat_id)},
              {"active", false},
              {"started_at", 0},
              {"ends_at", 0},
              {"remaining_sec", 0}};
  }
  return r;
}

}  // namespace plna::datad
