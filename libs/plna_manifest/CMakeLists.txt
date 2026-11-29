add_library(plna_manifest
  src/manifest.cpp
)
target_include_directories(plna_manifest
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_manifest
  PUBLIC
    plna_json
)
target_compile_options(plna_manifest PRIVATE -Wall -Wextra -Wpedantic)
