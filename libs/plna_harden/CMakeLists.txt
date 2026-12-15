add_library(plna_harden
  src/policy.cpp
  src/selfcheck.cpp
  src/tpm.cpp
  src/tpm_hw.cpp
  src/path_jail.cpp
  src/security_epoch.cpp
  src/ro_attest.cpp
  src/owner_pin.cpp
  src/shamir.cpp
  src/hub_tls.cpp
)
target_include_directories(plna_harden
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Optional real TPM2 (tpm2-tss). Without it, ProbeTpm never claims HW-ROOT.
find_package(PkgConfig QUIET)
set(PLNA_HAVE_TPM2_TSS 0)
if(PkgConfig_FOUND)
  pkg_check_modules(TSS2_ESYS QUIET tss2-esys)
  if(TSS2_ESYS_FOUND)
    set(PLNA_HAVE_TPM2_TSS 1)
    target_include_directories(plna_harden PRIVATE ${TSS2_ESYS_INCLUDE_DIRS})
    target_link_libraries(plna_harden PRIVATE ${TSS2_ESYS_LIBRARIES})
    target_compile_definitions(plna_harden PRIVATE PLNA_HAVE_TPM2_TSS=1)
    message(STATUS "plna_harden: tpm2-tss enabled (HW-ROOT path)")
  endif()
endif()
if(NOT PLNA_HAVE_TPM2_TSS)
  message(STATUS "plna_harden: tpm2-tss not found — NO-HW-ROOT / DEGRADED only")
endif()

target_link_libraries(plna_harden
  PUBLIC
    OpenSSL::Crypto
    plna_crypto
    plna_json
)
target_compile_options(plna_harden PRIVATE -Wall -Wextra -Wpedantic)
