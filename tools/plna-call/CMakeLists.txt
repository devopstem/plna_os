add_executable(plna-call src/main.cpp)
target_link_libraries(plna-call PRIVATE plna_ipc)
target_compile_options(plna-call PRIVATE -Wall -Wextra -Wpedantic)
