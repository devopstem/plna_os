add_executable(hello_sdk src/main.cpp)
target_link_libraries(hello_sdk PRIVATE plna_sdk)
target_compile_options(hello_sdk PRIVATE -Wall -Wextra -Wpedantic)
