add_executable(voiced src/main.cpp)
target_link_libraries(voiced PRIVATE plna_ipc plna_voice)
target_compile_options(voiced PRIVATE -Wall -Wextra -Wpedantic)
