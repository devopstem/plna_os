include(${CMAKE_SOURCE_DIR}/cmake/PlnaWayland.cmake)

set(PLNA_WL_GEN ${CMAKE_BINARY_DIR}/generated/wayland)
file(MAKE_DIRECTORY ${PLNA_WL_GEN})

add_custom_command(
  OUTPUT
    ${PLNA_WL_GEN}/xdg-shell-client-protocol.h
    ${PLNA_WL_GEN}/xdg-shell-server-protocol.h
    ${PLNA_WL_GEN}/xdg-shell-protocol.c
  COMMAND ${PLNA_WAYLAND_SCANNER} client-header
          ${PLNA_WL_PROTO_XML}
          ${PLNA_WL_GEN}/xdg-shell-client-protocol.h
  COMMAND ${PLNA_WAYLAND_SCANNER} server-header
          ${PLNA_WL_PROTO_XML}
          ${PLNA_WL_GEN}/xdg-shell-server-protocol.h
  COMMAND ${PLNA_WAYLAND_SCANNER} private-code
          ${PLNA_WL_PROTO_XML}
          ${PLNA_WL_GEN}/xdg-shell-protocol.c
  DEPENDS
    ${PLNA_WL_PROTO_XML}
    ${PLNA_WAYLAND_SCANNER}
  VERBATIM
  COMMENT "Generating xdg-shell Wayland protocol sources"
)

add_executable(plna-shell
  src/main.cpp
  src/tty_hud.cpp
  src/wayland_shell.cpp
  src/comp_server.cpp
  src/oobe.cpp
  src/oobe_wl.cpp
  src/hub_claim.cpp
  src/hub_oobe_wl.cpp
  src/hub_home_wl.cpp
  src/setup.cpp
  src/setup_wl.cpp
  src/recovery_qr.cpp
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
  plna_catalog
  plna_crypto
  plna_harden
  plna_ipc
  plna_qrcodegen
  wayland-client
  wayland-server
  cairo
  m
)
target_compile_options(plna-shell PRIVATE -Wall -Wextra -Wpedantic)
