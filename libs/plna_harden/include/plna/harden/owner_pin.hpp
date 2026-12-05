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
bool RecoverySecretConfigured(std::string_view root);

// Mint independent random recovery (NOT derived from owner PIN). Persists HMAC,
// returns plaintext once via *plaintext_out for QR/print. Caller must scrub.
PinResult MintRecoverySecret(std::string_view root, std::string* plaintext_out);

// Wipe recovery verifier only (does not touch owner PIN).
PinResult ClearRecoverySecret(std::string_view root);

// Atomic recovery: check secret → set new owner PIN → clear recovery.
// If SetOwnerPin fails, recovery material stays intact.
PinResult RecoverOwnerPin(std::string_view root, std::string_view secret,
                          std::string_view new_pin);

// Deprecated name kept for callers: clears recovery only (not owner PIN).
PinResult ConsumeRecoveryAndClearPin(std::string_view root);

}
