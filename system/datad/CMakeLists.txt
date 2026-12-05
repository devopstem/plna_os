add_executable(datad
  src/main.cpp
  src/db_store.cpp
  src/session_store.cpp
)
target_include_directories(datad PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(datad
  PRIVATE
    plna_ipc
    plna_catalog
    sqlite3
    Threads::Threads
    ${CMAKE_DL_LIBS}
)
target_compile_options(datad PRIVATE -Wall -Wextra -Wpedantic)
