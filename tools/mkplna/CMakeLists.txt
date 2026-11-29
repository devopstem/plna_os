add_executable(mkplna src/main.cpp)
target_link_libraries(mkplna
  PRIVATE
    plna_crypto
    plna_manifest
    plna_json
)
target_compile_options(mkplna PRIVATE -Wall -Wextra -Wpedantic)
