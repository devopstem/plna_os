add_executable(plna-init src/main.cpp)
target_link_libraries(plna-init PRIVATE plna_harden)
target_compile_options(plna-init PRIVATE -Wall -Wextra -Wpedantic)
