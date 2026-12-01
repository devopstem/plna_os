add_executable(aid src/main.cpp)
target_link_libraries(aid PRIVATE plna_ipc plna_voice)
target_compile_options(aid PRIVATE -Wall -Wextra -Wpedantic)
