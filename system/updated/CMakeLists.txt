add_executable(updated src/main.cpp)
target_link_libraries(updated PRIVATE plna_ipc)
target_compile_options(updated PRIVATE -Wall -Wextra -Wpedantic)
