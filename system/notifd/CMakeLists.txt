add_executable(notifd src/main.cpp)
target_link_libraries(notifd PRIVATE plna_ipc)
target_compile_options(notifd PRIVATE -Wall -Wextra -Wpedantic)
