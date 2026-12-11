add_executable(plna-enroll src/main.cpp)
target_link_libraries(plna-enroll
  PRIVATE
    plna_catalog
    plna_crypto
    plna_harden
    plna_json
)
target_compile_options(plna-enroll PRIVATE -Wall -Wextra -Wpedantic)
