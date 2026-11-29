add_executable(plna-spawn src/main.cpp)
target_link_libraries(plna-spawn PRIVATE plna_manifest plna_sandbox plna_ipc plna_harden)
target_compile_definitions(plna-spawn PRIVATE
  PLNA_SQUASHFUSE_BIN="${CMAKE_SOURCE_DIR}/third_party/host-sdk/bin/squashfuse"
)
target_compile_options(plna-spawn PRIVATE -Wall -Wextra -Wpedantic)
