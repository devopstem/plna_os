#include "plna/harden/owner_pin.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/crypto/hash.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::harden {
namespace {

bool ValidPin(std::string_view pin) {
  if (pin.size() < 6 || pin.size() > 32) return false;
  for (unsigned char c : pin) {
    if (c < 32 || c > 126) return false;
  }
  // Reject trivial defaults.
  if (pin == "000000" || pin == "123456" || pin == "password") return false;
  return true;
}

bool ReadSalt(const fs::path& path, std::string* out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  std::string s((std::istreambuf_iterator<char>(in)), {});
  if (s.size() != 32) return false;
  *out = std::move(s);
  return true;
}

bool WriteSalt(const fs::path& path, const std::string& salt) {
  const int fd = ::open(path.c_str(),
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                        0600);
  if (fd < 0) return false;
  const ssize_t n = ::write(fd, salt.data(), salt.size());
  ::close(fd);
  return n == static_cast<ssize_t>(salt.size());
}

std::string RandomSalt32() {
  std::string s(32, '\0');
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  const ssize_t n = ::read(fd, s.data(), s.size());
  ::close(fd);
  if (n != 32) return {};
  return s;
}

std::string MacHex(std::string_view salt, std::string_view secret) {
  const auto* k = reinterpret_cast<const uint8_t*>(salt.data());
  const auto* d = reinterpret_cast<const uint8_t*>(secret.data());
  const auto mac = plna::crypto::HmacSha512(
      std::span<const uint8_t>(k, salt.size()),
      std::span<const uint8_t>(d, secret.size()));
  return plna::crypto::ToHex(mac);
}

PinResult SetMacFile(const fs::path& cell, const char* json_name,
                     const char* salt_name, std::string_view secret,
                     const char* kind) {
  PinResult r;
  if (!ValidPin(secret) && std::string(kind) == "owner") {
    r.error = "DENIED: PIN must be 6..32 printable, not trivial";
    return r;
  }
  if (std::string(kind) == "recovery") {
    if (secret.size() < 16 || secret.size() > 128) {
      r.error = "DENIED: recovery secret length";
      return r;
    }
  }
  std::error_code ec;
  fs::create_directories(cell, ec);
  if (ec) {
    r.error = "DENIED: cannot create data/system";
    return r;
  }
  const auto salt = RandomSalt32();
  if (salt.size() != 32) {
    r.error = "DENIED: urandom failed";
    return r;
  }
  const auto mac = MacHex(salt, secret);
  json j{{"v", 1},
         {"kdf", "hmac-sha512"},
         {"kind", kind},
         {"mac", mac}};
  const auto jp = cell / json_name;
  const auto sp = cell / salt_name;
  {
    const int fd = ::open(jp.c_str(),
                          O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                          0600);
    if (fd < 0) {
      r.error = "DENIED: cannot write pin verifier";
      return r;
    }
    const auto body = j.dump(2) + "\n";
    const ssize_t n = ::write(fd, body.data(), body.size());
    ::close(fd);
    if (n != static_cast<ssize_t>(body.size())) {
      r.error = "DENIED: short write pin verifier";
      return r;
    }
  }
  if (!WriteSalt(sp, salt)) {
    r.error = "DENIED: cannot write salt";
    return r;
  }
  r.ok = true;
  return r;
}

PinResult CheckMacFile(const fs::path& cell, const char* json_name,
                       const char* salt_name, std::string_view secret) {
  PinResult r;
  const auto jp = cell / json_name;
  const auto sp = cell / salt_name;
  if (!fs::is_regular_file(jp) || !fs::is_regular_file(sp)) {
    r.error = "DENIED: not configured";
    return r;
  }
  std::string salt;
  if (!ReadSalt(sp, &salt)) {
    r.error = "DENIED: salt invalid";
    return r;
  }
  json j;
  try {
    std::ifstream in(jp);
    j = json::parse(in);
  } catch (...) {
    r.error = "DENIED: verifier corrupt";
    return r;
  }
  if (j.value("v", 0) != 1 || j.value("kdf", "") != "hmac-sha512") {
    r.error = "DENIED: verifier version";
    return r;
  }
  const auto expect = j.value("mac", "");
  const auto got = MacHex(salt, secret);
  if (!plna::crypto::SecureEqual(expect, got)) {
    r.error = "DENIED: mismatch";
    return r;
  }
  r.ok = true;
  return r;
}

}

PinResult SetOwnerPin(std::string_view root, std::string_view pin) {
  return SetMacFile(fs::path(std::string(root)) / "data" / "system",
                    "owner_pin.json", "owner_pin.salt", pin, "owner");
}

PinResult CheckOwnerPin(std::string_view root, std::string_view pin) {
  return CheckMacFile(fs::path(std::string(root)) / "data" / "system",
                      "owner_pin.json", "owner_pin.salt", pin);
}

bool OwnerPinConfigured(std::string_view root) {
  const fs::path cell = fs::path(std::string(root)) / "data" / "system";
  return fs::is_regular_file(cell / "owner_pin.json") &&
         fs::is_regular_file(cell / "owner_pin.salt");
}

PinResult SetRecoverySecret(std::string_view root, std::string_view secret) {
  return SetMacFile(fs::path(std::string(root)) / "data" / "system",
                    "recovery_pin.json", "recovery_pin.salt", secret, "recovery");
}

PinResult CheckRecoverySecret(std::string_view root, std::string_view secret) {
  return CheckMacFile(fs::path(std::string(root)) / "data" / "system",
                      "recovery_pin.json", "recovery_pin.salt", secret);
}

bool RecoverySecretConfigured(std::string_view root) {
  const fs::path cell = fs::path(std::string(root)) / "data" / "system";
  return fs::is_regular_file(cell / "recovery_pin.json") &&
         fs::is_regular_file(cell / "recovery_pin.salt");
}

namespace {

std::string Base32Encode(std::string_view raw) {
  static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out;
  out.reserve((raw.size() * 8 + 4) / 5);
  unsigned buffer = 0;
  int bits = 0;
  for (unsigned char c : raw) {
    buffer = (buffer << 8) | c;
    bits += 8;
    while (bits >= 5) {
      out.push_back(kAlpha[(buffer >> (bits - 5)) & 31]);
      bits -= 5;
    }
  }
  if (bits > 0) {
    out.push_back(kAlpha[(buffer << (5 - bits)) & 31]);
  }
  return out;
}

}  // namespace

PinResult MintRecoverySecret(std::string_view root, std::string* plaintext_out) {
  PinResult r;
  if (!plaintext_out) {
    r.error = "DENIED: plaintext_out required";
    return r;
  }
  // 20 bytes urandom → 32 base32 chars (independent of owner PIN).
  const auto raw = RandomSalt32();
  if (raw.size() != 32) {
    r.error = "DENIED: urandom failed";
    return r;
  }
  const std::string secret = Base32Encode(std::string_view(raw.data(), 20));
  if (secret.size() < 16) {
    r.error = "DENIED: recovery mint encode";
    return r;
  }
  auto set = SetRecoverySecret(root, secret);
  if (!set.ok) return set;
  *plaintext_out = secret;
  r.ok = true;
  return r;
}

PinResult ClearRecoverySecret(std::string_view root) {
  PinResult r;
  const fs::path cell = fs::path(std::string(root)) / "data" / "system";
  std::error_code ec1, ec2;
  fs::remove(cell / "recovery_pin.json", ec1);
  fs::remove(cell / "recovery_pin.salt", ec2);
  if (fs::exists(cell / "recovery_pin.json") ||
      fs::exists(cell / "recovery_pin.salt")) {
    r.error = "DENIED: recovery secret still present";
    return r;
  }
  r.ok = true;
  return r;
}

PinResult RecoverOwnerPin(std::string_view root, std::string_view secret,
                          std::string_view new_pin) {
  auto chk = CheckRecoverySecret(root, secret);
  if (!chk.ok) return chk;
  // Set new PIN first — recovery stays until this succeeds.
  auto set = SetOwnerPin(root, new_pin);
  if (!set.ok) return set;
  return ClearRecoverySecret(root);
}

PinResult ConsumeRecoveryAndClearPin(std::string_view root) {
  // Historical name: never delete owner PIN here (that race wiped the device).
  return ClearRecoverySecret(root);
}

}
