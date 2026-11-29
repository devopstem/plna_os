add_library(plna_sandbox
  src/landlock.cpp
  src/seccomp.cpp
  src/spawn.cpp
  src/namespace.cpp
  src/mount.cpp
)
target_include_directories(plna_sandbox
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_sandbox
  PUBLIC
    plna_manifest
)
target_compile_options(plna_sandbox PRIVATE -Wall -Wextra -Wpedantic)
