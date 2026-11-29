add_executable(mqttd src/main.cpp)
target_link_libraries(mqttd PRIVATE plna_ipc)
target_compile_options(mqttd PRIVATE -Wall -Wextra -Wpedantic)
