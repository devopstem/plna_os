add_library(plna_voice
  src/offline_pipeline.cpp
  src/engines_flag.cpp
)
target_include_directories(plna_voice
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(plna_voice
  PUBLIC
    plna_json
    plna_catalog
)
target_compile_options(plna_voice PRIVATE -Wall -Wextra -Wpedantic)

if(PLNA_WITH_VOICE_ENGINES)
  target_compile_definitions(plna_voice PUBLIC PLNA_WITH_VOICE_ENGINES=1)

  # Separate prefixes: whisper and llama each ship their own ggml. Do not
  # find_package both — the first ggml on the prefix path wins and mislinks.
  set(_plna_voice_prefix "${CMAKE_SOURCE_DIR}/.cache/voice-engines/install")
  set(_plna_host "${CMAKE_SOURCE_DIR}/.cache/voice-engines/host-dev")
  set(_plna_whisper_lib "${_plna_voice_prefix}/whisper/lib")
  set(_plna_llama_lib "${_plna_voice_prefix}/llama/lib")

  add_library(plna_voice_asr STATIC src/engines_whisper.cpp)
  target_include_directories(plna_voice_asr PRIVATE
    "${_plna_voice_prefix}/whisper/include")
  target_link_libraries(plna_voice_asr PUBLIC
    plna_voice
    "${_plna_whisper_lib}/libwhisper.a"
    "${_plna_whisper_lib}/libggml.a"
    "${_plna_whisper_lib}/libggml-cpu.a"
    "${_plna_whisper_lib}/libggml-base.a"
    gomp
    pthread)
  target_compile_options(plna_voice_asr PRIVATE -Wall -Wextra -Wpedantic)

  add_library(plna_voice_llm STATIC src/engines_llama.cpp)
  target_include_directories(plna_voice_llm PRIVATE
    "${_plna_voice_prefix}/llama/include")
  target_link_libraries(plna_voice_llm PUBLIC
    plna_voice
    "${_plna_llama_lib}/libllama.a"
    "${_plna_llama_lib}/libggml.a"
    "${_plna_llama_lib}/libggml-cpu.a"
    "${_plna_llama_lib}/libggml-base.a"
    gomp
    pthread)
  target_compile_options(plna_voice_llm PRIVATE -Wall -Wextra -Wpedantic)

  add_library(plna_voice_tts STATIC src/engines_piper.cpp)
  target_include_directories(plna_voice_tts PRIVATE
    "${_plna_host}/espeak/usr/include"
    "${_plna_host}/ort/usr/include")
  target_link_libraries(plna_voice_tts PUBLIC
    plna_voice
    "${_plna_host}/lib/libespeak-ng.so"
    "${_plna_host}/lib/libonnxruntime.so")
  target_compile_options(plna_voice_tts PRIVATE -Wall -Wextra -Wpedantic)
else()
  target_sources(plna_voice PRIVATE src/engines_stub.cpp)
endif()
