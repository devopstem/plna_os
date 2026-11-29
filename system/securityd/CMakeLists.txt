add_executable(securityd src/main.cpp)
target_link_libraries(securityd PRIVATE plna_ipc plna_harden plna_manifest)
target_compile_options(securityd PRIVATE -Wall -Wextra -Wpedantic)
