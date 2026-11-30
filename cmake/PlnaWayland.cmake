# Resolve wayland-scanner for protocol codegen.
# Prefer a system binary (portable CI: Ubuntu libwayland-bin) over the
# vendored host-sdk copy, which may need a newer libxml2 SONAME (e.g. .so.16).

set(PLNA_HOST_SDK "${CMAKE_SOURCE_DIR}/third_party/host-sdk")

find_program(PLNA_WAYLAND_SCANNER
  NAMES wayland-scanner
  PATHS
    /usr/bin
    /usr/local/bin
  NO_DEFAULT_PATH
)
if(NOT PLNA_WAYLAND_SCANNER)
  find_program(PLNA_WAYLAND_SCANNER NAMES wayland-scanner)
endif()

set(_plna_vendored_scanner "${PLNA_HOST_SDK}/bin/wayland-scanner")
if(NOT PLNA_WAYLAND_SCANNER AND EXISTS "${_plna_vendored_scanner}")
  # Only accept the vendored scanner if it can actually execute on this host.
  execute_process(
    COMMAND "${_plna_vendored_scanner}" --help
    RESULT_VARIABLE _plna_scanner_rc
    OUTPUT_QUIET
    ERROR_QUIET
  )
  if(_plna_scanner_rc EQUAL 0)
    set(PLNA_WAYLAND_SCANNER "${_plna_vendored_scanner}")
  endif()
endif()

if(NOT PLNA_WAYLAND_SCANNER)
  message(FATAL_ERROR
    "wayland-scanner not found or not runnable.\n"
    "  Install: libwayland-bin (Debian/Ubuntu) / wayland-devel\n"
    "  Or ensure ${_plna_vendored_scanner} has its shared libs (libxml2).")
endif()

message(STATUS "PLNA wayland-scanner: ${PLNA_WAYLAND_SCANNER}")

set(PLNA_WL_PROTO_XML
  "${PLNA_HOST_SDK}/wayland-protocols/stable/xdg-shell/xdg-shell.xml")
if(NOT EXISTS "${PLNA_WL_PROTO_XML}")
  message(FATAL_ERROR "Missing Wayland protocol XML: ${PLNA_WL_PROTO_XML}")
endif()
