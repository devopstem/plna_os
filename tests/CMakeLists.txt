add_executable(test_crypto test_crypto.cpp)
target_link_libraries(test_crypto PRIVATE plna_crypto)
add_test(NAME test_crypto COMMAND test_crypto)

add_executable(test_manifest test_manifest.cpp)
target_link_libraries(test_manifest PRIVATE plna_manifest)
add_test(NAME test_manifest COMMAND test_manifest)

add_executable(test_ipc test_ipc.cpp)
target_link_libraries(test_ipc PRIVATE plna_ipc)
add_test(NAME test_ipc COMMAND test_ipc)

add_executable(test_sql_guard test_sql_guard.cpp)
target_include_directories(test_sql_guard PRIVATE ${CMAKE_SOURCE_DIR}/system/datad/src)
add_test(NAME test_sql_guard COMMAND test_sql_guard)

add_executable(test_frame test_frame.cpp)
target_link_libraries(test_frame PRIVATE plna_ipc)
add_test(NAME test_frame COMMAND test_frame)

add_executable(test_sealed_token test_sealed_token.cpp)
target_link_libraries(test_sealed_token PRIVATE plna_ipc)
add_test(NAME test_sealed_token COMMAND test_sealed_token)

add_executable(test_base64 test_base64.cpp)
target_link_libraries(test_base64 PRIVATE plna_crypto)
add_test(NAME test_base64 COMMAND test_base64)

add_executable(test_harden test_harden.cpp)
target_link_libraries(test_harden PRIVATE plna_harden)
add_test(NAME test_harden COMMAND test_harden)

add_executable(test_sdk_version test_sdk_version.cpp)
target_link_libraries(test_sdk_version PRIVATE plna_sdk)
add_test(NAME test_sdk_version COMMAND test_sdk_version)

add_executable(test_sdk_abi test_sdk_abi.cpp)
target_link_libraries(test_sdk_abi PRIVATE plna_sdk)
add_test(NAME test_sdk_abi COMMAND test_sdk_abi)

add_executable(test_hal test_hal.cpp)
target_link_libraries(test_hal PRIVATE plna_hal)
add_test(NAME test_hal COMMAND test_hal)

add_executable(test_seccomp test_seccomp.cpp)
target_link_libraries(test_seccomp PRIVATE plna_sandbox)
add_test(NAME test_seccomp COMMAND test_seccomp)

add_executable(test_namespace test_namespace.cpp)
target_link_libraries(test_namespace PRIVATE plna_sandbox)
add_test(NAME test_namespace COMMAND test_namespace)

add_executable(test_mount_policy test_mount_policy.cpp)
target_link_libraries(test_mount_policy PRIVATE plna_sandbox)
add_test(NAME test_mount_policy COMMAND test_mount_policy)

add_executable(test_voice_pipeline test_voice_pipeline.cpp)
target_link_libraries(test_voice_pipeline PRIVATE plna_voice)
add_test(NAME test_voice_pipeline COMMAND test_voice_pipeline)
