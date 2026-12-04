add_executable(netd src/main.cpp)
target_link_libraries(netd PRIVATE plna_ipc plna_crypto plna_hal plna_catalog OpenSSL::SSL)
target_compile_options(netd PRIVATE -Wall -Wextra -Wpedantic)
