add_executable(inputd src/main.cpp)
target_link_libraries(inputd PRIVATE plna_ipc plna_hal)
target_compile_options(inputd PRIVATE -Wall -Wextra -Wpedantic)
