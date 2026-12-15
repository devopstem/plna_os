set(PLNA_HOST_SDK ${CMAKE_SOURCE_DIR}/third_party/host-sdk)
set(PLNA_WL_GEN ${CMAKE_BINARY_DIR}/generated/wayland)

add_executable(hub-dashboard
  src/main.cpp
  ${PLNA_WL_GEN}/xdg-shell-protocol.c
)
target_include_directories(hub-dashboard PRIVATE
  ${PLNA_WL_GEN}
  ${PLNA_HOST_SDK}/include
  ${PLNA_HOST_SDK}/include/cairo
  ${PLNA_HOST_SDK}/include/pixman-1
)
target_link_directories(hub-dashboard PRIVATE ${PLNA_HOST_SDK}/lib)
target_link_libraries(hub-dashboard PRIVATE
  plna_sdk
  plna_catalog
  plna_qrcodegen
  wayland-client
  cairo
  m
)
target_compile_options(hub-dashboard PRIVATE -Wall -Wextra -Wpedantic)

add_custom_target(hub_dashboard_wayland_protocol
  DEPENDS
    ${PLNA_WL_GEN}/xdg-shell-protocol.c
    ${PLNA_WL_GEN}/xdg-shell-client-protocol.h
)
add_dependencies(hub-dashboard hub_dashboard_wayland_protocol)
set_source_files_properties(
  ${PLNA_WL_GEN}/xdg-shell-protocol.c
  PROPERTIES GENERATED TRUE
)
