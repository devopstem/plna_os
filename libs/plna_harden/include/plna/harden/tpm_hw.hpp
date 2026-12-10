#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace plna::harden {

// Real TPM2 NV seal path (optional build). Never claim HW-ROOT without this.
bool TpmHwAvailable();
bool TpmHwSeal(const std::string& root,
               const std::string& name,
               const std::vector<std::uint8_t>& plaintext,
               std::string& error);
bool TpmHwUnseal(const std::string& root,
                 const std::string& name,
                 std::vector<std::uint8_t>& plaintext,
                 std::string& error);

}  // namespace plna::harden
