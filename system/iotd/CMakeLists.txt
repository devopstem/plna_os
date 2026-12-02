add_executable(iotd src/main.cpp)
target_link_libraries(iotd PRIVATE plna_ipc plna_catalog)
target_compile_options(iotd PRIVATE -Wall -Wextra -Wpedantic)
