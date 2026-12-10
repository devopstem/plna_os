add_executable(securityd src/main.cpp src/enroll_serve.cpp)
target_link_libraries(securityd PRIVATE plna_ipc plna_harden plna_manifest
                      plna_catalog)
target_compile_options(securityd PRIVATE -Wall -Wextra -Wpedantic)
