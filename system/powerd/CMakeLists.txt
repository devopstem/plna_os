add_executable(powerd src/main.cpp)
target_link_libraries(powerd PRIVATE plna_ipc plna_hal)
target_compile_options(powerd PRIVATE -Wall -Wextra -Wpedantic)
