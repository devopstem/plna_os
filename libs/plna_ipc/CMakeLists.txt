add_library(plna_ipc
  src/capability.cpp
  src/frame.cpp
  src/protocol.cpp
  src/socket_util.cpp
  src/client.cpp
  src/sealed_token.cpp
)
target_include_directories(plna_ipc
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_ipc
  PUBLIC
    plna_crypto
    plna_json
)
target_compile_options(plna_ipc PRIVATE -Wall -Wextra -Wpedantic)
