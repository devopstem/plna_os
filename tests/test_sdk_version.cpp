#include <cstring>
#include <iostream>

#include "plna/sdk/c_api.h"
#include "plna/sdk/client.hpp"

int main() {
  static_assert(PLNA_SDK_VERSION_MAJOR == 1);
  static_assert(PLNA_SDK_VERSION_MINOR == 0);
  static_assert(PLNA_SDK_VERSION_PATCH == 0);
  static_assert(PLNA_SDK_ABI_LEVEL == 1);

  if (plna::sdk::Client::Version() != "1.0.0") {
    std::cerr << "Client::Version mismatch: " << plna::sdk::Client::Version()
              << "\n";
    return 1;
  }
  if (std::strcmp(plna_sdk_version(), "1.0.0") != 0) {
    std::cerr << "plna_sdk_version mismatch: " << plna_sdk_version() << "\n";
    return 1;
  }
  if (std::strcmp(plna_sdk_version(), PLNA_SDK_VERSION_STRING) != 0 ||
      plna::sdk::Client::Version() != PLNA_SDK_VERSION_STRING) {
    std::cerr << "SDK version string drifted from version.h\n";
    return 1;
  }
  std::cout << "test_sdk_version OK\n";
  return 0;
}
