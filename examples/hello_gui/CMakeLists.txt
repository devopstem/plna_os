set(PLNA_HOST_SDK ${CMAKE_SOURCE_DIR}/third_party/host-sdk)
set(PLNA_WL_GEN ${CMAKE_BINARY_DIR}/generated/wayland)

add_executable(hello_gui
  main.cpp
  ${PLNA_WL_GEN}/xdg-shell-protocol.c
)
target_include_directories(hello_gui PRIVATE
  ${PLNA_WL_GEN}
  ${PLNA_HOST_SDK}/include
  ${PLNA_HOST_SDK}/include/cairo
  ${PLNA_HOST_SDK}/include/pixman-1
)
target_link_directories(hello_gui PRIVATE ${PLNA_HOST_SDK}/lib)
target_link_libraries(hello_gui PRIVATE wayland-client cairo m)
target_compile_options(hello_gui PRIVATE -Wall -Wextra -Wpedantic)
