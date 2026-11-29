add_executable(audiod src/main.cpp)
target_link_libraries(audiod PRIVATE plna_ipc plna_hal)
target_compile_options(audiod PRIVATE -Wall -Wextra -Wpedantic)
