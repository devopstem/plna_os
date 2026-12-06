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

find_path(XKBCOMMON_INCLUDE_DIR xkbcommon/xkbcommon.h
  HINTS
    ${CMAKE_SOURCE_DIR}/third_party/xkbcommon-root/usr/include
    /usr/include
)
find_library(XKBCOMMON_LIBRARY xkbcommon
  HINTS
    ${CMAKE_SOURCE_DIR}/third_party/xkbcommon-root/usr/lib/x86_64-linux-gnu
    /usr/lib/x86_64-linux-gnu
    /usr/lib
)
if(NOT XKBCOMMON_INCLUDE_DIR OR NOT XKBCOMMON_LIBRARY)
  message(FATAL_ERROR
    "libxkbcommon not found (install libxkbcommon-dev, or extract debs into "
    "third_party/xkbcommon-root)")
endif()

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
  src/keyboard_xkb.cpp
  ${PLNA_WL_GEN}/xdg-shell-protocol.c
)

target_include_directories(plna-shell PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${PLNA_WL_GEN}
  ${PLNA_HOST_SDK}/include
  ${PLNA_HOST_SDK}/include/cairo
  ${PLNA_HOST_SDK}/include/pixman-1
  ${XKBCOMMON_INCLUDE_DIR}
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
  ${XKBCOMMON_LIBRARY}
)
target_compile_options(plna-shell PRIVATE -Wall -Wextra -Wpedantic)
