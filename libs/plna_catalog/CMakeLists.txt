add_library(plna_catalog
  src/commands.cpp
  src/intents.cpp
  src/enroll.cpp
  src/enroll_apps.cpp
  src/enroll_bind.cpp
)
target_include_directories(plna_catalog
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_catalog
  PUBLIC
    plna_json
    plna_crypto
    plna_manifest
)
target_compile_options(plna_catalog PRIVATE -Wall -Wextra -Wpedantic)
