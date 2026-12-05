# Nayuki QR Code generator (MIT) — https://www.nayuki.io/page/qr-code-generator-library
add_library(plna_qrcodegen STATIC qrcodegen.cpp)
target_include_directories(plna_qrcodegen PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(plna_qrcodegen PUBLIC cxx_std_17)
target_compile_options(plna_qrcodegen PRIVATE -Wall -Wextra)
