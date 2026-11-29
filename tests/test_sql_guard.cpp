#include <cassert>
#include <iostream>
#include <string>

#include "../system/datad/src/sql_guard.hpp"

int main() {
  std::string reason;
  assert(plna::datad::IsSqlAllowed("SELECT * FROM notes", reason));
  assert(plna::datad::IsSqlAllowed(
      "INSERT INTO notes(title) VALUES(:title)", reason));
  assert(!plna::datad::IsSqlAllowed("ATTACH DATABASE 'x' AS y", reason));
  assert(!plna::datad::IsSqlAllowed("SELECT 1; SELECT 2", reason));
  assert(!plna::datad::IsSqlAllowed("DROP TABLE notes", reason));
  std::cout << "test_sql_guard OK\n";
  return 0;
}
