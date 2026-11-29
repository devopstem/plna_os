set(PLNA_HOST_SDK ${CMAKE_SOURCE_DIR}/third_party/host-sdk)
set(PLNA_WL_GEN ${CMAKE_BINARY_DIR}/generated/wayland)

file(MAKE_DIRECTORY ${PLNA_WL_GEN})

add_custom_command(
  OUTPUT
    ${PLNA_WL_GEN}/xdg-shell-client-protocol.h
    ${PLNA_WL_GEN}/xdg-shell-server-protocol.h
    ${PLNA_WL_GEN}/xdg-shell-protocol.c
  COMMAND ${PLNA_HOST_SDK}/bin/wayland-scanner client-header
          ${PLNA_HOST_SDK}/wayland-protocols/stable/xdg-shell/xdg-shell.xml
          ${PLNA_WL_GEN}/xdg-shell-client-protocol.h
  COMMAND ${PLNA_HOST_SDK}/bin/wayland-scanner server-header
          ${PLNA_HOST_SDK}/wayland-protocols/stable/xdg-shell/xdg-shell.xml
          ${PLNA_WL_GEN}/xdg-shell-server-protocol.h
  COMMAND ${PLNA_HOST_SDK}/bin/wayland-scanner private-code
          ${PLNA_HOST_SDK}/wayland-protocols/stable/xdg-shell/xdg-shell.xml
          ${PLNA_WL_GEN}/xdg-shell-protocol.c
  DEPENDS
    ${PLNA_HOST_SDK}/wayland-protocols/stable/xdg-shell/xdg-shell.xml
    ${PLNA_HOST_SDK}/bin/wayland-scanner
  VERBATIM
)

add_executable(plna-shell
  src/main.cpp
  src/tty_hud.cpp
  src/wayland_shell.cpp
  src/comp_server.cpp
  ${PLNA_WL_GEN}/xdg-shell-protocol.c
)

target_include_directories(plna-shell PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${PLNA_WL_GEN}
  ${PLNA_HOST_SDK}/include
  ${PLNA_HOST_SDK}/include/cairo
  ${PLNA_HOST_SDK}/include/pixman-1
)

target_link_directories(plna-shell PRIVATE ${PLNA_HOST_SDK}/lib)
target_link_libraries(plna-shell PRIVATE
  plna_json
  wayland-client
  wayland-server
  cairo
  m
)
target_compile_options(plna-shell PRIVATE -Wall -Wextra -Wpedantic)
