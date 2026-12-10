#include "plna/harden/owner_pin.hpp"

#include "plna/harden/shamir.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cstring>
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

int Base32Value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= '2' && c <= '7') return 26 + (c - '2');
  return -1;
}

bool Base32DecodeStrict(std::string_view in, std::vector<uint8_t>* out) {
  if (!out) return false;
  out->clear();
  if (in.empty()) return false;
  unsigned buffer = 0;
  int bits = 0;
  for (char c : in) {
    const int v = Base32Value(c);
    if (v < 0) return false;
    buffer = (buffer << 5) | static_cast<unsigned>(v);
    bits += 5;
    if (bits >= 8) {
      out->push_back(static_cast<uint8_t>((buffer >> (bits - 8)) & 0xff));
      bits -= 8;
    }
  }
  return !out->empty();
}

void ScrubString(std::string* s) {
  if (!s || s->empty()) return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

void ScrubBytes(std::vector<uint8_t>* v) {
  if (!v || v->empty()) return;
  explicit_bzero(v->data(), v->size());
  v->clear();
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
  const std::string secret =
      Base32Encode(std::string_view(raw.data(), kRecoverySecretBytes));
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

PinResult MintRecoveryShares(std::string_view root,
                             std::vector<std::string>* shares_out) {
  PinResult r;
  if (!shares_out) {
    r.error = "DENIED: shares_out required";
    return r;
  }
  shares_out->clear();
  const auto raw_full = RandomSalt32();
  if (raw_full.size() != 32) {
    r.error = "DENIED: urandom failed";
    return r;
  }
  std::vector<uint8_t> raw(raw_full.begin(),
                           raw_full.begin() +
                               static_cast<std::ptrdiff_t>(kRecoverySecretBytes));
  std::string master = Base32Encode(
      std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
  if (master.size() < 16) {
    ScrubBytes(&raw);
    ScrubString(&master);
    r.error = "DENIED: recovery mint encode";
    return r;
  }
  auto set = SetRecoverySecret(root, master);
  ScrubString(&master);
  if (!set.ok) {
    ScrubBytes(&raw);
    return set;
  }

  std::vector<ShamirShare> parts;
  std::string serr;
  if (!ShamirSplit(raw, kRecoveryThreshold, kRecoveryShareCount, &parts,
                   &serr)) {
    ClearRecoverySecret(root);
    ScrubBytes(&raw);
    r.error = serr.empty() ? "DENIED: shamir split" : serr;
    return r;
  }
  ScrubBytes(&raw);

  shares_out->reserve(parts.size());
  for (auto& p : parts) {
    if (p.index < 1 || p.index > static_cast<uint8_t>(kRecoveryShareCount) ||
        p.y.size() != kRecoverySecretBytes) {
      shares_out->clear();
      ClearRecoverySecret(root);
      r.error = "DENIED: shamir share shape";
      return r;
    }
    const std::string body = Base32Encode(
        std::string_view(reinterpret_cast<const char*>(p.y.data()), p.y.size()));
    std::string enc;
    enc.push_back(static_cast<char>('0' + p.index));
    enc += body;
    shares_out->push_back(std::move(enc));
    ScrubBytes(&p.y);
  }
  if (shares_out->size() != static_cast<size_t>(kRecoveryShareCount)) {
    shares_out->clear();
    ClearRecoverySecret(root);
    r.error = "DENIED: shamir share count";
    return r;
  }
  r.ok = true;
  return r;
}

PinResult ParseRecoveryShare(std::string_view raw, uint8_t* index_out,
                             std::string* body_out) {
  PinResult r;
  if (!index_out || !body_out) {
    r.error = "DENIED: parse out required";
    return r;
  }
  *index_out = 0;
  body_out->clear();
  // Uppercase / drop whitespace first; keep '-' until QR prefix is stripped.
  std::string s;
  s.reserve(raw.size());
  for (unsigned char c : raw) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
    s.push_back(static_cast<char>(std::toupper(c)));
  }
  if (s.rfind("PLNA-RSHARE:1:", 0) == 0) {
    s.erase(0, 14);
  }
  // Drop dashes for typed "1: ABCD-EFGH" / "1/5:ABCD-...".
  {
    std::string compact;
    compact.reserve(s.size());
    for (char c : s) {
      if (c == '-') continue;
      compact.push_back(c);
    }
    ScrubString(&s);
    s = std::move(compact);
  }
  // Optional "i/5:" prefix (slashes survive dash strip).
  if (s.size() >= 4 && (s[0] >= '1' && s[0] <= '9') && s[1] == '/' &&
      (s[2] >= '1' && s[2] <= '9') && s[3] == ':') {
    s.erase(0, 4);
  } else if (s.size() >= 2 && (s[0] >= '1' && s[0] <= '5') && s[1] == ':') {
    // "1:BODY" after dash strip → drop colon.
    s.erase(1, 1);
  }
  if (s.size() < 2 || s[0] < '1' || s[0] > '5') {
    ScrubString(&s);
    r.error = "DENIED: share index";
    return r;
  }
  const uint8_t idx = static_cast<uint8_t>(s[0] - '0');
  const std::string body = s.substr(1);
  ScrubString(&s);
  if (body.size() < 16 || body.size() > 64) {
    r.error = "DENIED: share body length";
    return r;
  }
  for (char c : body) {
    if (Base32Value(c) < 0) {
      r.error = "DENIED: share body charset";
      return r;
    }
  }
  std::vector<uint8_t> y;
  if (!Base32DecodeStrict(body, &y) || y.size() != kRecoverySecretBytes) {
    ScrubBytes(&y);
    r.error = "DENIED: share body decode";
    return r;
  }
  ScrubBytes(&y);
  *index_out = idx;
  *body_out = body;
  r.ok = true;
  return r;
}

std::string FormatRecoveryShareDisplay(uint8_t index, std::string_view body) {
  std::string out;
  out.push_back(static_cast<char>('0' + index));
  out.push_back(':');
  out.push_back(' ');
  for (size_t i = 0; i < body.size(); ++i) {
    if (i && (i % 4) == 0) out.push_back('-');
    out.push_back(body[i]);
  }
  return out;
}

PinResult CombineRecoveryShares(std::string_view root,
                                const std::vector<std::string>& share_strings,
                                std::string* master_out) {
  PinResult r;
  if (!master_out) {
    r.error = "DENIED: master_out required";
    return r;
  }
  master_out->clear();
  if (!RecoverySecretConfigured(root)) {
    r.error = "DENIED: not configured";
    return r;
  }
  const size_t n = share_strings.size();
  if (n < static_cast<size_t>(kRecoveryThreshold) ||
      n > static_cast<size_t>(kRecoveryShareCount)) {
    r.error = "DENIED: need 3..5 distinct shares";
    return r;
  }

  std::vector<ShamirShare> parts;
  parts.reserve(n);
  bool seen[6] = {};
  for (const auto& raw : share_strings) {
    uint8_t idx = 0;
    std::string body;
    auto pr = ParseRecoveryShare(raw, &idx, &body);
    if (!pr.ok) {
      ScrubString(&body);
      return pr;
    }
    if (idx < 1 || idx > static_cast<uint8_t>(kRecoveryShareCount) ||
        seen[idx]) {
      ScrubString(&body);
      r.error = "DENIED: duplicate or bad share index";
      return r;
    }
    seen[idx] = true;
    std::vector<uint8_t> y;
    if (!Base32DecodeStrict(body, &y) || y.size() != kRecoverySecretBytes) {
      ScrubString(&body);
      ScrubBytes(&y);
      r.error = "DENIED: share decode";
      return r;
    }
    ScrubString(&body);
    ShamirShare sh;
    sh.index = idx;
    sh.y = std::move(y);
    parts.push_back(std::move(sh));
  }

  std::vector<uint8_t> secret;
  std::string serr;
  if (!ShamirCombine(parts, kRecoveryThreshold, &secret, &serr)) {
    for (auto& p : parts) ScrubBytes(&p.y);
    r.error = serr.empty() ? "DENIED: shamir combine" : serr;
    return r;
  }
  for (auto& p : parts) ScrubBytes(&p.y);

  if (secret.size() != kRecoverySecretBytes) {
    ScrubBytes(&secret);
    r.error = "DENIED: combined length";
    return r;
  }
  *master_out = Base32Encode(
      std::string_view(reinterpret_cast<const char*>(secret.data()),
                       secret.size()));
  ScrubBytes(&secret);
  auto chk = CheckRecoverySecret(root, *master_out);
  if (!chk.ok) {
    ScrubString(master_out);
    return chk;
  }
  r.ok = true;
  return r;
}

PinResult RecoverOwnerPinFromShares(std::string_view root,
                                    const std::vector<std::string>& shares,
                                    std::string_view new_pin) {
  std::string master;
  auto comb = CombineRecoveryShares(root, shares, &master);
  if (!comb.ok) {
    ScrubString(&master);
    return comb;
  }
  // Set new PIN first — recovery stays until this succeeds.
  auto set = SetOwnerPin(root, new_pin);
  if (!set.ok) {
    ScrubString(&master);
    return set;
  }
  ScrubString(&master);
  return ClearRecoverySecret(root);
}

PinResult ClearRecoverySecret(std::string_view root) {
  PinResult r;
  // Fail closed (S2083): fixed leaf names only; reject traversal; require
  // resolved parent under weakly_canonical(root) before remove.
  if (root.empty()) {
    r.error = "DENIED: empty root";
    return r;
  }
  const std::string root_s(root);
  if (root_s.find("..") != std::string::npos) {
    r.error = "DENIED: root path";
    return r;
  }
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(fs::path(root_s), ec);
  if (ec || root_c.empty()) {
    r.error = "DENIED: root resolve";
    return r;
  }
  const fs::path cell = fs::path(root_s) / "data" / "system";
  if (cell.generic_string().find("..") != std::string::npos) {
    r.error = "DENIED: cell path";
    return r;
  }
  auto remove_leaf = [&](const char* leaf) -> bool {
    if (!leaf || !*leaf || std::string_view(leaf).find('/') != std::string_view::npos ||
        std::string_view(leaf).find("..") != std::string_view::npos) {
      return false;
    }
    const fs::path cand = cell / leaf;
    if (cand.generic_string().find("..") != std::string::npos) return false;
    // If cell does not exist yet, nothing to clear.
    if (!fs::exists(cell, ec)) return true;
    const fs::path cell_c = fs::weakly_canonical(cell, ec);
    if (ec || cell_c.empty()) return false;
    auto rs = root_c.lexically_normal().string();
    const auto cs = cell_c.lexically_normal().string();
    if (!rs.empty() && rs.back() != '/') rs.push_back('/');
    if (cs != root_c.lexically_normal().string() && cs.rfind(rs, 0) != 0) {
      return false;
    }
    if (!fs::exists(cand, ec)) return true;
    fs::remove(cand, ec);
    return !fs::exists(cand, ec);
  };
  if (!remove_leaf("recovery_pin.json") || !remove_leaf("recovery_pin.salt")) {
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
