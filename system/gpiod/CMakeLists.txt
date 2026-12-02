add_executable(gpiod src/main.cpp)
target_link_libraries(gpiod PRIVATE plna_ipc plna_hal plna_catalog)
target_compile_options(gpiod PRIVATE -Wall -Wextra -Wpedantic)
