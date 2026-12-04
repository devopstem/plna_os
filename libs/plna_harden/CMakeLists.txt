add_library(plna_harden
  src/policy.cpp
  src/selfcheck.cpp
  src/tpm.cpp
  src/ro_attest.cpp
  src/owner_pin.cpp
)
target_include_directories(plna_harden
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_harden
  PUBLIC
    OpenSSL::Crypto
    plna_crypto
    plna_json
)
target_compile_options(plna_harden PRIVATE -Wall -Wextra -Wpedantic)
