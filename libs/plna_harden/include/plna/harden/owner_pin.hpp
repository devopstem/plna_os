#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Owner PIN + Shamir recovery (ADR-011). Fail closed. Never store plaintext PIN.
namespace plna::harden {

inline constexpr int kRecoveryThreshold = 3;
inline constexpr int kRecoveryShareCount = 5;
inline constexpr size_t kRecoverySecretBytes = 20;  // 160-bit master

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
// Stores HMAC of the *master* secret — never share material.
PinResult SetRecoverySecret(std::string_view root, std::string_view secret);
PinResult CheckRecoverySecret(std::string_view root, std::string_view secret);
bool RecoverySecretConfigured(std::string_view root);

// Mint independent random recovery master (NOT derived from owner PIN). Persists
// HMAC, returns plaintext once via *plaintext_out. Prefer MintRecoveryShares for
// product paths. Caller must scrub.
PinResult MintRecoverySecret(std::string_view root, std::string* plaintext_out);

// Shamir 3-of-5: mint master → persist HMAC → return 5 typed share strings.
// Share format (normalized): "<index 1-5>" + base32(y). Display with dashes OK.
// Caller must scrub each share after custody handoff.
PinResult MintRecoveryShares(std::string_view root,
                             std::vector<std::string>* shares_out);

// Parse one typed/QR share into index + body. Accepts dashes/spaces/lowercase,
// optional "PLNA-RSHARE:1:i/5:" prefix, optional "i/5:" prefix.
PinResult ParseRecoveryShare(std::string_view raw, uint8_t* index_out,
                             std::string* body_out);

// Group base32 for display: N: XXXX-XXXX-...
std::string FormatRecoveryShareDisplay(uint8_t index, std::string_view body);

// Strict combine of exactly threshold..n distinct shares → master base32, then
// HMAC check. Does not consume recovery.
PinResult CombineRecoveryShares(std::string_view root,
                                const std::vector<std::string>& share_strings,
                                std::string* master_out);

// Atomic: parse+combine (strict) → CheckRecovery → SetOwnerPin → ClearRecovery.
// Bad PIN / bad shares → fail closed; recovery verifier stays.
PinResult RecoverOwnerPinFromShares(std::string_view root,
                                    const std::vector<std::string>& shares,
                                    std::string_view new_pin);

// Wipe recovery verifier only (does not touch owner PIN).
PinResult ClearRecoverySecret(std::string_view root);

// Atomic recovery with master secret (tests / combine result). Prefer shares API.
PinResult RecoverOwnerPin(std::string_view root, std::string_view secret,
                          std::string_view new_pin);

// Deprecated name kept for callers: clears recovery only (not owner PIN).
PinResult ConsumeRecoveryAndClearPin(std::string_view root);

}  // namespace plna::harden
