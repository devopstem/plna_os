#include "db_store.hpp"

#include <stdexcept>

#include "sql_guard.hpp"

namespace plna::datad {

DbStore::DbStore(std::filesystem::path db_root) : db_root_(std::move(db_root)) {
  std::filesystem::create_directories(db_root_);
}

DbStore::~DbStore() {
  std::lock_guard lock(mu_);
  for (auto& [_, db] : dbs_) {
    sqlite3_close(db);
  }
  dbs_.clear();
}

sqlite3* DbStore::OpenPackageDb(const std::string& package) {
  if (package.empty() || package.find("..") != std::string::npos ||
      package.find('/') != std::string::npos) {
    throw std::runtime_error("invalid package id");
  }
  auto it = dbs_.find(package);
  if (it != dbs_.end())
    return it->second;

  const auto path = db_root_ / (package + ".sqlite");
  sqlite3* db = nullptr;
  if (sqlite3_open_v2(path.string().c_str(),
                      &db,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      nullptr) != SQLITE_OK) {
    const char* err = db ? sqlite3_errmsg(db) : "open failed";
    if (db)
      sqlite3_close(db);
    throw std::runtime_error(err);
  }
  sqlite3_exec(db, "PRAGMA foreign_keys=ON;", nullptr, nullptr, nullptr);
#if defined(SQLITE_DBCONFIG_DEFENSIVE)
  sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
#endif
#if defined(SQLITE_DBCONFIG_TRUSTED_SCHEMA)
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
#endif
  dbs_[package] = db;
  return db;
}

void DbStore::BindParams(sqlite3_stmt* stmt, const nlohmann::json& params) {
  if (!params.is_object())
    return;
  for (auto it = params.begin(); it != params.end(); ++it) {
    const std::string name = std::string(":") + it.key();
    const int idx = sqlite3_bind_parameter_index(stmt, name.c_str());
    if (idx == 0)
      continue;
    const auto& v = it.value();
    if (v.is_null()) {
      sqlite3_bind_null(stmt, idx);
    } else if (v.is_number_integer()) {
      sqlite3_bind_int64(stmt, idx, v.get<std::int64_t>());
    } else if (v.is_number_float()) {
      sqlite3_bind_double(stmt, idx, v.get<double>());
    } else if (v.is_boolean()) {
      sqlite3_bind_int(stmt, idx, v.get<bool>() ? 1 : 0);
    } else if (v.is_string()) {
      const auto s = v.get<std::string>();
      sqlite3_bind_text(stmt, idx, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
    } else {
      throw std::runtime_error("unsupported param type for " + it.key());
    }
  }
}

nlohmann::json DbStore::StepAll(sqlite3_stmt* stmt, bool return_rows) {
  nlohmann::json rows = nlohmann::json::array();
  int changes = 0;
  while (true) {
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      if (!return_rows)
        continue;
      nlohmann::json row = nlohmann::json::object();
      const int cols = sqlite3_column_count(stmt);
      for (int i = 0; i < cols; ++i) {
        const char* name = sqlite3_column_name(stmt, i);
        switch (sqlite3_column_type(stmt, i)) {
          case SQLITE_INTEGER:
            row[name] = sqlite3_column_int64(stmt, i);
            break;
          case SQLITE_FLOAT:
            row[name] = sqlite3_column_double(stmt, i);
            break;
          case SQLITE_TEXT:
            row[name] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, i));
            break;
          case SQLITE_NULL:
            row[name] = nullptr;
            break;
          default:
            row[name] = nullptr;
            break;
        }
      }
      rows.push_back(std::move(row));
    } else if (rc == SQLITE_DONE) {
      changes = sqlite3_changes(sqlite3_db_handle(stmt));
      break;
    } else {
      throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
    }
  }
  if (return_rows) {
    return nlohmann::json{{"rows", rows}, {"count", rows.size()}};
  }
  return nlohmann::json{{"changes", changes}};
}

nlohmann::json DbStore::Exec(const std::string& package,
                             const std::string& sql,
                             const nlohmann::json& params) {
  std::string reason;
  if (!IsSqlAllowed(sql, reason)) {
    throw std::runtime_error(reason);
  }
  const std::string trimmed = TrimSql(sql);
  const auto u = Upper(trimmed);
  if (u.rfind("SELECT", 0) == 0) {
    throw std::runtime_error("use query method for SELECT");
  }
  std::lock_guard lock(mu_);
  sqlite3* db = OpenPackageDb(package);
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, trimmed.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
    throw std::runtime_error(sqlite3_errmsg(db));
  }
  try {
    BindParams(stmt, params);
    auto out = StepAll(stmt, false);
    sqlite3_finalize(stmt);
    return out;
  } catch (...) {
    sqlite3_finalize(stmt);
    throw;
  }
}

nlohmann::json DbStore::Query(const std::string& package,
                              const std::string& sql,
                              const nlohmann::json& params) {
  std::string reason;
  if (!IsSqlAllowed(sql, reason)) {
    throw std::runtime_error(reason);
  }
  const std::string trimmed = TrimSql(sql);
  const auto u = Upper(trimmed);
  if (u.rfind("SELECT", 0) != 0) {
    throw std::runtime_error("query requires SELECT");
  }
  std::lock_guard lock(mu_);
  sqlite3* db = OpenPackageDb(package);
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, trimmed.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
    throw std::runtime_error(sqlite3_errmsg(db));
  }
  try {
    BindParams(stmt, params);
    auto out = StepAll(stmt, true);
    sqlite3_finalize(stmt);
    return out;
  } catch (...) {
    sqlite3_finalize(stmt);
    throw;
  }
}

nlohmann::json DbStore::EnsureSchema(const std::string& package, const std::string& ddl) {
  std::string reason;
  if (!IsSqlAllowed(ddl, reason)) {
    throw std::runtime_error(reason);
  }
  const std::string trimmed = TrimSql(ddl);
  const auto u = Upper(trimmed);
  if (u.rfind("CREATE TABLE", 0) != 0 && u.rfind("CREATE INDEX", 0) != 0) {
    throw std::runtime_error("ensure_schema requires CREATE TABLE|INDEX");
  }
  std::lock_guard lock(mu_);
  sqlite3* db = OpenPackageDb(package);
  char* err = nullptr;
  if (sqlite3_exec(db, trimmed.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = err ? err : "schema failed";
    sqlite3_free(err);
    throw std::runtime_error(msg);
  }
  return nlohmann::json{{"ok", true}};
}

}  // namespace plna::datad
