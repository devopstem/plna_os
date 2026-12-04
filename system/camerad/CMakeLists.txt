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

# System libzbar. libzbar.so.0 is enough when the dev symlink is absent.
# Without both the header and the library, decode_qr fails closed.
unset(PLNA_ZBAR_LIBRARY CACHE)
find_library(PLNA_ZBAR_LIBRARY NAMES zbar)
if(NOT PLNA_ZBAR_LIBRARY)
  foreach(_cand IN ITEMS
      /usr/lib/x86_64-linux-gnu/libzbar.so.0
      /usr/lib/aarch64-linux-gnu/libzbar.so.0
      /usr/lib64/libzbar.so.0
      /usr/lib/libzbar.so.0
      /lib/x86_64-linux-gnu/libzbar.so.0
      /lib/aarch64-linux-gnu/libzbar.so.0)
    if(EXISTS "${_cand}")
      set(PLNA_ZBAR_LIBRARY "${_cand}" CACHE FILEPATH "zbar library" FORCE)
      break()
    endif()
  endforeach()
endif()

set(_zbar_hints /usr/include /usr/local/include)
if(DEFINED ENV{HOME} AND NOT "$ENV{HOME}" STREQUAL "")
  list(APPEND _zbar_hints "$ENV{HOME}/.local/include")
endif()
unset(PLNA_ZBAR_INCLUDE_DIR CACHE)
find_path(PLNA_ZBAR_INCLUDE_DIR NAMES zbar.h HINTS ${_zbar_hints})

if(PLNA_ZBAR_INCLUDE_DIR AND PLNA_ZBAR_LIBRARY)
  message(STATUS "camerad: zbar include ${PLNA_ZBAR_INCLUDE_DIR}")
  message(STATUS "camerad: zbar library ${PLNA_ZBAR_LIBRARY}")
  target_compile_definitions(camerad PRIVATE PLNA_HAVE_ZBAR=1)
  target_include_directories(camerad SYSTEM PRIVATE ${PLNA_ZBAR_INCLUDE_DIR})
  target_link_libraries(camerad PRIVATE ${PLNA_ZBAR_LIBRARY})
else()
  message(STATUS "camerad: zbar unavailable; decode_qr returns DENIED")
endif()
