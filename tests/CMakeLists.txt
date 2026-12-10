# Private mkdtemp helper (tests/test_tmpdir.hpp)
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

# CI builds RelWithDebInfo (-DNDEBUG). Security suites use <cassert> — keep
# asserts live so crypto/IPC/SQL/PIN tests actually execute under ctest.
add_compile_options(-UNDEBUG)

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
set_tests_properties(test_namespace PROPERTIES SKIP_RETURN_CODE 77)

add_executable(test_mount_policy test_mount_policy.cpp)
target_link_libraries(test_mount_policy PRIVATE plna_sandbox)
add_test(NAME test_mount_policy COMMAND test_mount_policy)
set_tests_properties(test_mount_policy PROPERTIES SKIP_RETURN_CODE 77)

add_executable(test_voice_pipeline test_voice_pipeline.cpp)
target_link_libraries(test_voice_pipeline PRIVATE plna_voice)
add_test(NAME test_voice_pipeline COMMAND test_voice_pipeline)

add_executable(test_catalog test_catalog.cpp)
target_link_libraries(test_catalog PRIVATE plna_catalog)
add_test(NAME test_catalog COMMAND test_catalog)

add_executable(test_enroll test_enroll.cpp)
target_link_libraries(test_enroll PRIVATE plna_catalog)
add_test(NAME test_enroll COMMAND test_enroll)

add_executable(test_enroll_mint test_enroll_mint.cpp)
target_link_libraries(test_enroll_mint PRIVATE plna_catalog plna_crypto)
add_test(NAME test_enroll_mint COMMAND test_enroll_mint)

add_executable(test_security_epoch test_security_epoch.cpp)
target_link_libraries(test_security_epoch PRIVATE plna_harden)
add_test(NAME test_security_epoch COMMAND test_security_epoch)

add_executable(test_session_pc test_session_pc.cpp
  ${CMAKE_SOURCE_DIR}/system/datad/src/session_store.cpp)
target_include_directories(test_session_pc PRIVATE
  ${CMAKE_SOURCE_DIR}/system/datad/src)
target_link_libraries(test_session_pc PRIVATE plna_catalog plna_ipc)
add_test(NAME test_session_pc COMMAND test_session_pc)

add_executable(test_enroll_cli test_enroll_cli.cpp)
target_link_libraries(test_enroll_cli PRIVATE plna_catalog plna_crypto)
add_dependencies(test_enroll_cli plna-enroll)
add_test(NAME test_enroll_cli COMMAND test_enroll_cli)
set_tests_properties(test_enroll_cli PROPERTIES
  ENVIRONMENT "PLNA_ENROLL_BIN=$<TARGET_FILE:plna-enroll>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_enroll_apps test_enroll_apps.cpp)
target_link_libraries(test_enroll_apps PRIVATE plna_catalog plna_crypto)
add_dependencies(test_enroll_apps plna-enroll mkplna packaged)
add_test(NAME test_enroll_apps COMMAND test_enroll_apps)
set_tests_properties(test_enroll_apps PROPERTIES
  ENVIRONMENT "PLNA_ENROLL_BIN=$<TARGET_FILE:plna-enroll>;PLNA_MKPLNA_BIN=$<TARGET_FILE:mkplna>;PLNA_PACKAGED_BIN=$<TARGET_FILE:packaged>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_netd_hub test_netd_hub.cpp)
target_link_libraries(test_netd_hub PRIVATE plna_catalog plna_crypto plna_ipc)
add_dependencies(test_netd_hub netd)
add_test(NAME test_netd_hub COMMAND test_netd_hub)
set_tests_properties(test_netd_hub PROPERTIES
  ENVIRONMENT "PLNA_NETD_BIN=$<TARGET_FILE:netd>;PLNA_ALLOW_BROKER_DIRECT=1;PLNA_DEMO=1"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_oobe test_oobe.cpp)
target_link_libraries(test_oobe PRIVATE plna_catalog plna_crypto)
add_dependencies(test_oobe plna-shell plna-enroll)
add_test(NAME test_oobe COMMAND test_oobe)
set_tests_properties(test_oobe PROPERTIES
  ENVIRONMENT "PLNA_SHELL_BIN=$<TARGET_FILE:plna-shell>;PLNA_ENROLL_BIN=$<TARGET_FILE:plna-enroll>;PLNA_SECURITYD_BIN=$<TARGET_FILE:securityd>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)
add_dependencies(test_oobe securityd)

add_executable(test_owner_pin test_owner_pin.cpp)
target_link_libraries(test_owner_pin PRIVATE plna_harden)
add_test(NAME test_owner_pin COMMAND test_owner_pin)

add_executable(test_shamir test_shamir.cpp)
target_link_libraries(test_shamir PRIVATE plna_harden)
add_test(NAME test_shamir COMMAND test_shamir)

add_executable(test_setup_prefs
  test_setup_prefs.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/setup.cpp)
target_include_directories(test_setup_prefs PRIVATE
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src)
target_link_libraries(test_setup_prefs PRIVATE plna_json)
add_test(NAME test_setup_prefs COMMAND test_setup_prefs)

add_executable(test_hub_claim
  test_hub_claim.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_claim.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_home_wl.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/oobe.cpp)
target_include_directories(test_hub_claim PRIVATE
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src)
target_link_libraries(test_hub_claim PRIVATE
  plna_json plna_catalog plna_crypto plna_harden plna_ipc)
add_test(NAME test_hub_claim COMMAND test_hub_claim)

add_executable(test_hub_claim_seed
  test_hub_claim_seed.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_claim.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_home_wl.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/oobe.cpp)
target_include_directories(test_hub_claim_seed PRIVATE
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src)
target_link_libraries(test_hub_claim_seed PRIVATE
  plna_json plna_catalog plna_crypto plna_harden plna_ipc)
add_dependencies(test_hub_claim_seed mkplna packaged)
add_test(NAME test_hub_claim_seed COMMAND test_hub_claim_seed)
set_tests_properties(test_hub_claim_seed PROPERTIES
  ENVIRONMENT "PLNA_MKPLNA_BIN=$<TARGET_FILE:mkplna>;PLNA_PACKAGED_BIN=$<TARGET_FILE:packaged>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_recovery_qr
  test_recovery_qr.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/recovery_qr.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_claim.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/oobe.cpp)
target_include_directories(test_recovery_qr PRIVATE
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src)
target_link_libraries(test_recovery_qr PRIVATE
  plna_json plna_catalog plna_crypto plna_harden plna_ipc plna_qrcodegen)
add_test(NAME test_recovery_qr COMMAND test_recovery_qr)

add_executable(test_hub_recovery_e2e
  test_hub_recovery_e2e.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/recovery_qr.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/hub_claim.cpp
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src/oobe.cpp)
target_include_directories(test_hub_recovery_e2e PRIVATE
  ${CMAKE_SOURCE_DIR}/system/plna-shell/src)
target_link_libraries(test_hub_recovery_e2e PRIVATE
  plna_json plna_catalog plna_crypto plna_harden plna_ipc plna_qrcodegen)
add_test(NAME test_hub_recovery_e2e COMMAND test_hub_recovery_e2e)

add_executable(test_club_session_live
  test_club_session_live.cpp
  ${CMAKE_SOURCE_DIR}/system/datad/src/session_store.cpp)
target_include_directories(test_club_session_live PRIVATE
  ${CMAKE_SOURCE_DIR}/system/datad/src)
target_link_libraries(test_club_session_live PRIVATE plna_ipc plna_json)
add_test(NAME test_club_session_live COMMAND test_club_session_live)

add_executable(test_camerad_qr test_camerad_qr.cpp)
target_link_libraries(test_camerad_qr PRIVATE plna_ipc plna_crypto)
add_dependencies(test_camerad_qr camerad)
add_test(NAME test_camerad_qr COMMAND test_camerad_qr)
set_tests_properties(test_camerad_qr PROPERTIES
  ENVIRONMENT "PLNA_CAMERAD_BIN=$<TARGET_FILE:camerad>;PLNA_ALLOW_BROKER_DIRECT=1;PLNA_DEMO=1"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_hub_dashboard_store test_hub_dashboard_store.cpp)
target_link_libraries(test_hub_dashboard_store PRIVATE plna_harden)
add_dependencies(test_hub_dashboard_store hub-dashboard)
add_test(NAME test_hub_dashboard_store COMMAND test_hub_dashboard_store)
set_tests_properties(test_hub_dashboard_store PROPERTIES
  ENVIRONMENT "PLNA_HUB_DASHBOARD_BIN=$<TARGET_FILE:hub-dashboard>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)

add_executable(test_spawn_flags test_spawn_flags.cpp)
add_dependencies(test_spawn_flags plna-spawn)
add_test(NAME test_spawn_flags COMMAND test_spawn_flags)
set_tests_properties(test_spawn_flags PROPERTIES
  ENVIRONMENT "PLNA_SPAWN_BIN=$<TARGET_FILE:plna-spawn>"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
  SKIP_RETURN_CODE 77)
