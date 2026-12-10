add_executable(packaged src/main.cpp)
target_link_libraries(packaged
  PRIVATE
    plna_crypto
    plna_manifest
    plna_harden
)
target_compile_options(packaged PRIVATE -Wall -Wextra -Wpedantic)
