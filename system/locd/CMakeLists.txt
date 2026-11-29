add_executable(locd src/main.cpp)
target_link_libraries(locd PRIVATE plna_ipc plna_hal)
target_compile_options(locd PRIVATE -Wall -Wextra -Wpedantic)
