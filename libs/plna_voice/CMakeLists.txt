add_library(plna_voice
  src/offline_pipeline.cpp
)
target_include_directories(plna_voice
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_voice
  PUBLIC
    plna_json
)
target_compile_options(plna_voice PRIVATE -Wall -Wextra -Wpedantic)
