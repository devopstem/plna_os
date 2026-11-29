add_library(plna_crypto
  src/hash.cpp
  src/ed25519.cpp
  src/base64.cpp
)
target_include_directories(plna_crypto
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_crypto
  PUBLIC
    OpenSSL::Crypto
)
target_compile_options(plna_crypto PRIVATE -Wall -Wextra -Wpedantic)
