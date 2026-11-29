add_library(plna_sdk
  src/client.cpp
  src/c_api.cpp
)
target_include_directories(plna_sdk
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_sdk
  PUBLIC
    plna_ipc
    plna_json
)
target_compile_options(plna_sdk PRIVATE -Wall -Wextra -Wpedantic)
