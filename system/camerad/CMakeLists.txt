set(PLNA_HOST_SDK ${CMAKE_SOURCE_DIR}/third_party/host-sdk)

add_executable(camerad src/main.cpp)
target_include_directories(camerad PRIVATE
  ${PLNA_HOST_SDK}/include
  ${PLNA_HOST_SDK}/include/cairo
  ${PLNA_HOST_SDK}/include/pixman-1
)
target_link_directories(camerad PRIVATE ${PLNA_HOST_SDK}/lib)
target_link_libraries(camerad PRIVATE plna_ipc plna_crypto plna_hal cairo m)
target_compile_options(camerad PRIVATE -Wall -Wextra -Wpedantic)
