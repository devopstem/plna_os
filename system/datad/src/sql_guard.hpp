#pragma once

#include <cctype>
#include <string>
#include <string_view>

namespace plna::datad {

inline std::string Upper(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s)
    out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
  return out;
}

// Host-scaffold SQL policy: single statement, no ATTACH/PRAGMA/VACUUM tricks.
inline bool IsSqlAllowed(std::string_view sql, std::string& reason) {
  std::string trimmed;
  trimmed.reserve(sql.size());
  bool seen = false;
  for (char c : sql) {
    if (!seen && std::isspace(static_cast<unsigned char>(c)))
      continue;
    seen = true;
    trimmed.push_back(c);
  }
  while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) {
    trimmed.pop_back();
  }
  if (trimmed.empty()) {
    reason = "empty sql";
    return false;
  }
  // Disallow multi-statement.
  for (size_t i = 0; i + 1 < trimmed.size(); ++i) {
    if (trimmed[i] == ';') {
      reason = "multiple statements forbidden";
      return false;
    }
  }
  if (!trimmed.empty() && trimmed.back() == ';') {
    trimmed.pop_back();
  }

  const auto u = Upper(trimmed);
  const char* banned[] = {
      "ATTACH",
      "DETACH",
      "PRAGMA",
      "VACUUM",
      "REINDEX",
      "LOAD_EXTENSION",
      "INTO OUTFILE",
      "SQLITE_DBPAGE",
      "SQLITE_DBPTR",
      "SQLITE_SCHEMA",
      "SQLITE_TEMP_",
      "SQLITE_MASTER",
      "AS SELECT",
  };
  for (const char* b : banned) {
    if (u.find(b) != std::string::npos) {
      reason = std::string("forbidden keyword: ") + b;
      return false;
    }
  }
  if (!(u.rfind("SELECT", 0) == 0 || u.rfind("INSERT", 0) == 0 || u.rfind("UPDATE", 0) == 0 ||
        u.rfind("DELETE", 0) == 0 || u.rfind("CREATE TABLE", 0) == 0 ||
        u.rfind("CREATE INDEX", 0) == 0)) {
    reason = "only SELECT/INSERT/UPDATE/DELETE/CREATE TABLE|INDEX allowed";
    return false;
  }
  return true;
}

// Same trim rules as IsSqlAllowed — keep Exec/Query checks consistent.
inline std::string TrimSql(std::string_view sql) {
  std::string trimmed;
  trimmed.reserve(sql.size());
  bool seen = false;
  for (char c : sql) {
    if (!seen && std::isspace(static_cast<unsigned char>(c)))
      continue;
    seen = true;
    trimmed.push_back(c);
  }
  while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) {
    trimmed.pop_back();
  }
  if (!trimmed.empty() && trimmed.back() == ';')
    trimmed.pop_back();
  return trimmed;
}

}  // namespace plna::datad
