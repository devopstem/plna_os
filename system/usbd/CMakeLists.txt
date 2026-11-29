add_executable(usbd src/main.cpp)
target_link_libraries(usbd PRIVATE plna_ipc plna_hal)
target_compile_options(usbd PRIVATE -Wall -Wextra -Wpedantic)
