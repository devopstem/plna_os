add_executable(bled src/main.cpp)
target_link_libraries(bled PRIVATE plna_ipc plna_hal)
target_compile_options(bled PRIVATE -Wall -Wextra -Wpedantic)
