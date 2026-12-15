add_executable(ipcd src/main.cpp)
target_link_libraries(ipcd PRIVATE plna_ipc plna_harden plna_catalog)
target_compile_options(ipcd PRIVATE -Wall -Wextra -Wpedantic)
