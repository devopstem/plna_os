add_library(plna_hal src/sysfs.cpp)
target_include_directories(plna_hal PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(plna_hal PUBLIC plna_json)
target_compile_options(plna_hal PRIVATE -Wall -Wextra -Wpedantic)
