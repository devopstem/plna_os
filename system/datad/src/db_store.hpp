#pragma once

#include <filesystem>
#include <mutex>
#include <sqlite3.h>
#include <string>
#include <unordered_map>

#include <nlohmann/json.hpp>

namespace plna::datad {

class DbStore {
 public:
  explicit DbStore(std::filesystem::path db_root);
  ~DbStore();

  DbStore(const DbStore&) = delete;
  DbStore& operator=(const DbStore&) = delete;

  nlohmann::json Exec(const std::string& package,
                      const std::string& sql,
                      const nlohmann::json& params);
  nlohmann::json Query(const std::string& package,
                       const std::string& sql,
                       const nlohmann::json& params);
  nlohmann::json EnsureSchema(const std::string& package, const std::string& ddl);

 private:
  sqlite3* OpenPackageDb(const std::string& package);
  void BindParams(sqlite3_stmt* stmt, const nlohmann::json& params);
  nlohmann::json StepAll(sqlite3_stmt* stmt, bool return_rows);

  std::filesystem::path db_root_;
  std::mutex mu_;
  std::unordered_map<std::string, sqlite3*> dbs_;
};

}  // namespace plna::datad
