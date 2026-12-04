#pragma once

#include <string>
#include <string_view>

// Owner PIN + recovery verifier (ADR-011). Fail closed. Never store plaintext PIN.
namespace plna::harden {

struct PinResult {
  bool ok = false;
  std::string error;
};

// Create/overwrite owner PIN verifier at data/system/owner_pin.json (+ .salt).
// PIN must be 6..32 digits/ascii; rejects empty/default.
PinResult SetOwnerPin(std::string_view root, std::string_view pin);

// Verify PIN against stored HMAC-SHA-512. Missing file → DENIED.
PinResult CheckOwnerPin(std::string_view root, std::string_view pin);

bool OwnerPinConfigured(std::string_view root);

// One-time recovery verifier (separate from enroll). data/system/recovery_pin.json
PinResult SetRecoverySecret(std::string_view root, std::string_view secret);
PinResult CheckRecoverySecret(std::string_view root, std::string_view secret);

// After successful recovery check: wipe recovery material and require new PIN.
PinResult ConsumeRecoveryAndClearPin(std::string_view root);

}  // namespace plna::harden
