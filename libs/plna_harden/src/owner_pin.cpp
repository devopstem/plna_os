#include "plna/harden/owner_pin.hpp"

#include <cctype>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <span>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <nlohmann/json.hpp>

#include "plna/crypto/ed25519.hpp"
#include "plna/crypto/hash.hpp"
#include "plna/harden/path_jail.hpp"
#include "plna/harden/shamir.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::harden {
namespace {

bool ValidPin(std::string_view pin) {
  if (pin.size() < 6 || pin.size() > 32)
    return false;
  for (unsigned char c : pin) {
    if (c < 32 || c > 126)
      return false;
  }
  // Reject trivial defaults.
  if (pin == "000000" || pin == "123456" || pin == "password")
    return false;
  return true;
}

bool ReadSalt(const fs::path& path, std::string* out) {
  std::ifstream in(path, std::ios::binary);
  if (!in)
    return false;
  std::string s((std::istreambuf_iterator<char>(in)), {});
  if (s.size() != 32)
    return false;
  *out = std::move(s);
  return true;
}

bool WriteSalt(const fs::path& path, const std::string& salt) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return false;
  const ssize_t n = ::write(fd, salt.data(), salt.size());
  ::close(fd);
  return n == static_cast<ssize_t>(salt.size());
}

std::string RandomSalt32() {
  std::string s(32, '\0');
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return {};
  const ssize_t n = ::read(fd, s.data(), s.size());
  ::close(fd);
  if (n != 32)
    return {};
  return s;
}

std::string MacHex(std::string_view salt, std::string_view secret) {
  const auto* k = reinterpret_cast<const uint8_t*>(salt.data());
  const auto* d = reinterpret_cast<const uint8_t*>(secret.data());
  const auto mac = plna::crypto::HmacSha512(std::span<const uint8_t>(k, salt.size()),
                                            std::span<const uint8_t>(d, secret.size()));
  return plna::crypto::ToHex(mac);
}

PinResult SetMacFile(const fs::path& cell,
                     const char* json_name,
                     const char* salt_name,
                     std::string_view secret,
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
  json j{{"v", 1}, {"kdf", "hmac-sha512"}, {"kind", kind}, {"mac", mac}};
  const auto jp = cell / json_name;
  const auto sp = cell / salt_name;
  {
    const int fd = ::open(jp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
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

PinResult CheckMacFile(const fs::path& cell,
                       const char* json_name,
                       const char* salt_name,
                       std::string_view secret) {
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

}  // namespace

PinResult SetOwnerPin(std::string_view root, std::string_view pin) {
  return SetMacFile(fs::path(std::string(root)) / "data" / "system",
                    "owner_pin.json",
                    "owner_pin.salt",
                    pin,
                    "owner");
}

PinResult CheckOwnerPin(std::string_view root, std::string_view pin) {
  return CheckMacFile(
      fs::path(std::string(root)) / "data" / "system", "owner_pin.json", "owner_pin.salt", pin);
}

bool OwnerPinConfigured(std::string_view root) {
  const fs::path cell = fs::path(std::string(root)) / "data" / "system";
  return fs::is_regular_file(cell / "owner_pin.json") &&
         fs::is_regular_file(cell / "owner_pin.salt");
}

PinResult SetRecoverySecret(std::string_view root, std::string_view secret) {
  return SetMacFile(fs::path(std::string(root)) / "data" / "system",
                    "recovery_pin.json",
                    "recovery_pin.salt",
                    secret,
                    "recovery");
}

PinResult CheckRecoverySecret(std::string_view root, std::string_view secret) {
  return CheckMacFile(fs::path(std::string(root)) / "data" / "system",
                      "recovery_pin.json",
                      "recovery_pin.salt",
                      secret);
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
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= '2' && c <= '7')
    return 26 + (c - '2');
  return -1;
}

bool Base32DecodeStrict(std::string_view in, std::vector<uint8_t>* out) {
  if (!out)
    return false;
  out->clear();
  if (in.empty())
    return false;
  unsigned buffer = 0;
  int bits = 0;
  for (char c : in) {
    const int v = Base32Value(c);
    if (v < 0) {
      out->clear();
      return false;
    }
    buffer = (buffer << 5) | static_cast<unsigned>(v);
    bits += 5;
    if (bits >= 8) {
      out->push_back(static_cast<uint8_t>((buffer >> (bits - 8)) & 0xff));
      bits -= 8;
    }
  }
  // Reject trailing partial symbols (length must encode whole bytes only).
  if (bits != 0) {
    out->clear();
    return false;
  }
  return !out->empty();
}

void ScrubString(std::string* s) {
  if (!s || s->empty())
    return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

void ScrubBytes(std::vector<uint8_t>* v) {
  if (!v || v->empty())
    return;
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
  const std::string secret = Base32Encode(std::string_view(raw.data(), kRecoverySecretBytes));
  if (secret.size() < 16) {
    r.error = "DENIED: recovery mint encode";
    return r;
  }
  auto set = SetRecoverySecret(root, secret);
  if (!set.ok)
    return set;
  *plaintext_out = secret;
  r.ok = true;
  return r;
}

PinResult MintRecoveryShares(std::string_view root, std::vector<std::string>* shares_out) {
  PinResult r;
  if (!shares_out) {
    r.error = "DENIED: shares_out required";
    return r;
  }
  shares_out->clear();
  std::string raw_full = RandomSalt32();
  if (raw_full.size() != 32) {
    r.error = "DENIED: urandom failed";
    return r;
  }
  std::vector<uint8_t> raw(raw_full.begin(),
                           raw_full.begin() + static_cast<std::ptrdiff_t>(kRecoverySecretBytes));
  ScrubString(&raw_full);
  std::string master =
      Base32Encode(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
  if (master.size() < 16) {
    ScrubBytes(&raw);
    ScrubString(&master);
    r.error = "DENIED: recovery mint encode";
    return r;
  }
  auto set = SetRecoverySecret(root, master);
  if (!set.ok) {
    ScrubBytes(&raw);
    ScrubString(&master);
    return set;
  }
  // Persist recovery attest pub while master is still in memory (LAN rotate proof).
  auto persist = PersistRecoveryAttestPub(root, master);
  ScrubString(&master);
  if (!persist.ok) {
    ClearRecoverySecret(root);
    ScrubBytes(&raw);
    return persist;
  }

  std::vector<ShamirShare> parts;
  std::string serr;
  if (!ShamirSplit(raw, kRecoveryThreshold, kRecoveryShareCount, &parts, &serr)) {
    ClearRecoverySecret(root);
    ScrubBytes(&raw);
    for (auto& p : parts)
      ScrubBytes(&p.y);
    r.error = serr.empty() ? "DENIED: shamir split" : serr;
    return r;
  }
  ScrubBytes(&raw);

  auto scrub_shares_out = [&]() {
    for (auto& s : *shares_out)
      ScrubString(&s);
    shares_out->clear();
  };

  shares_out->reserve(parts.size());
  for (auto& p : parts) {
    if (p.index < 1 || p.index > static_cast<uint8_t>(kRecoveryShareCount) ||
        p.y.size() != kRecoverySecretBytes) {
      scrub_shares_out();
      for (auto& q : parts)
        ScrubBytes(&q.y);
      ClearRecoverySecret(root);
      r.error = "DENIED: shamir share shape";
      return r;
    }
    std::string body =
        Base32Encode(std::string_view(reinterpret_cast<const char*>(p.y.data()), p.y.size()));
    std::string enc;
    enc.push_back(static_cast<char>('0' + p.index));
    enc += body;
    ScrubString(&body);
    shares_out->push_back(std::move(enc));
    ScrubBytes(&p.y);
  }
  if (shares_out->size() != static_cast<size_t>(kRecoveryShareCount)) {
    scrub_shares_out();
    ClearRecoverySecret(root);
    r.error = "DENIED: shamir share count";
    return r;
  }
  r.ok = true;
  return r;
}

PinResult ParseRecoveryShare(std::string_view raw, uint8_t* index_out, std::string* body_out) {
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
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
      continue;
    s.push_back(static_cast<char>(std::toupper(c)));
  }
  // QR: PLNA-RSHARE:1:i/5:BODY — keep index; do not strip i/5 into bare BODY.
  uint8_t idx_from_prefix = 0;
  if (s.rfind("PLNA-RSHARE:1:", 0) == 0) {
    s.erase(0, 14);
    if (s.size() >= 4 && (s[0] >= '1' && s[0] <= '5') && s[1] == '/' &&
        (s[2] >= '1' && s[2] <= '9') && s[3] == ':') {
      idx_from_prefix = static_cast<uint8_t>(s[0] - '0');
      s.erase(0, 4);  // leave BODY only; index taken from prefix
    }
  }
  // Drop dashes for typed "1: ABCD-EFGH" / "1/5:ABCD-...".
  {
    std::string compact;
    compact.reserve(s.size());
    for (char c : s) {
      if (c == '-')
        continue;
      compact.push_back(c);
    }
    ScrubString(&s);
    s = std::move(compact);
  }
  uint8_t idx = 0;
  std::string body;
  if (idx_from_prefix != 0) {
    idx = idx_from_prefix;
    body = s;
    ScrubString(&s);
  } else if (s.size() >= 4 && (s[0] >= '1' && s[0] <= '5') && s[1] == '/' &&
             (s[2] >= '1' && s[2] <= '9') && s[3] == ':') {
    // Typed/display "i/5:BODY" without QR header.
    idx = static_cast<uint8_t>(s[0] - '0');
    body = s.substr(4);
    ScrubString(&s);
  } else if (s.size() >= 2 && (s[0] >= '1' && s[0] <= '5') && s[1] == ':') {
    // "1:BODY" after dash strip → drop colon.
    idx = static_cast<uint8_t>(s[0] - '0');
    body = s.substr(2);
    ScrubString(&s);
  } else if (s.size() >= 2 && s[0] >= '1' && s[0] <= '5') {
    // Normalized mint form: "<index><base32 body>".
    idx = static_cast<uint8_t>(s[0] - '0');
    body = s.substr(1);
    ScrubString(&s);
  } else {
    ScrubString(&s);
    r.error = "DENIED: share index";
    return r;
  }
  if (idx < 1 || idx > 5) {
    ScrubString(&body);
    r.error = "DENIED: share index";
    return r;
  }
  // 20-byte share → exactly 32 base32 chars (no trailing partial symbols).
  if (body.size() != 32) {
    ScrubString(&body);
    r.error = "DENIED: share body length";
    return r;
  }
  for (char c : body) {
    if (Base32Value(c) < 0) {
      ScrubString(&body);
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
    if (i && (i % 4) == 0)
      out.push_back('-');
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
  if (n < static_cast<size_t>(kRecoveryThreshold) || n > static_cast<size_t>(kRecoveryShareCount)) {
    r.error = "DENIED: need 3..5 distinct shares";
    return r;
  }

  std::vector<ShamirShare> parts;
  parts.reserve(n);
  auto scrub_parts = [&]() {
    for (auto& p : parts)
      ScrubBytes(&p.y);
    parts.clear();
  };
  bool seen[6] = {};
  for (const auto& raw : share_strings) {
    uint8_t idx = 0;
    std::string body;
    auto pr = ParseRecoveryShare(raw, &idx, &body);
    if (!pr.ok) {
      ScrubString(&body);
      scrub_parts();
      return pr;
    }
    if (idx < 1 || idx > static_cast<uint8_t>(kRecoveryShareCount) || seen[idx]) {
      ScrubString(&body);
      scrub_parts();
      r.error = "DENIED: duplicate or bad share index";
      return r;
    }
    seen[idx] = true;
    std::vector<uint8_t> y;
    if (!Base32DecodeStrict(body, &y) || y.size() != kRecoverySecretBytes) {
      ScrubString(&body);
      ScrubBytes(&y);
      scrub_parts();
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
    for (auto& p : parts)
      ScrubBytes(&p.y);
    r.error = serr.empty() ? "DENIED: shamir combine" : serr;
    return r;
  }
  for (auto& p : parts)
    ScrubBytes(&p.y);

  if (secret.size() != kRecoverySecretBytes) {
    ScrubBytes(&secret);
    r.error = "DENIED: combined length";
    return r;
  }
  *master_out =
      Base32Encode(std::string_view(reinterpret_cast<const char*>(secret.data()), secret.size()));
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
  PinResult r;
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
  auto clr = ClearRecoverySecret(root);
  if (clr.ok)
    return clr;
  // PIN already changed; burn old HMAC by reminting into scrubbed buffer so
  // prior shares cannot reset again. Caller must show/custody the new set.
  std::vector<std::string> burn;
  auto remint = MintRecoveryShares(root, &burn);
  for (auto& s : burn)
    ScrubString(&s);
  if (!remint.ok) {
    r.error = "DENIED: pin set; recovery inconsistent";
    return r;
  }
  // Signal success: PIN+new verifier exist; UI must re-show shares via remint.
  r.ok = true;
  return r;
}

PinResult ClearRecoverySecret(std::string_view root) {
  PinResult r;
  // Fail closed (S2083): allowlisted leaf names only; rebuild path from
  // weakly_canonical(parent) / filename after PathUnder check (same jail
  // pattern as shell WriteTextNoFollow).
  if (root.empty() || std::string(root).find("..") != std::string::npos) {
    r.error = "DENIED: root path";
    return r;
  }
  std::error_code ec;
  const fs::path root_c = fs::weakly_canonical(fs::path(std::string(root)), ec);
  if (ec || root_c.empty()) {
    r.error = "DENIED: root resolve";
    return r;
  }
  auto under_root = [&](const fs::path& p) -> bool {
    const auto raw = p.generic_string();
    if (raw.find("..") != std::string::npos)
      return false;
    auto rs = root_c.lexically_normal().string();
    const auto cs = p.lexically_normal().string();
    if (cs == rs)
      return true;
    if (!rs.empty() && rs.back() != '/')
      rs.push_back('/');
    return cs.rfind(rs, 0) == 0;
  };
  auto unlink_allowlisted = [&](const char* leaf) -> bool {
    // Allowlist only — never concatenate arbitrary user path segments.
    if (std::strcmp(leaf, "recovery_pin.json") != 0 &&
        std::strcmp(leaf, "recovery_pin.salt") != 0) {
      return false;
    }
    const fs::path cell_lex = root_c / "data" / "system";
    if (!fs::exists(cell_lex, ec))
      return true;
    const fs::path cell_c = fs::weakly_canonical(cell_lex, ec);
    if (ec || cell_c.empty() || !under_root(cell_c))
      return false;
    // Rebuild from jailed parent + fixed filename (breaks taint to unlink).
    const fs::path safe = cell_c / fs::path(leaf).filename();
    if (safe.filename().generic_string() != leaf)
      return false;
    if (safe.generic_string().find("..") != std::string::npos)
      return false;
    if (!under_root(safe))
      return false;
    if (!fs::exists(safe, ec) && !fs::is_symlink(safe, ec))
      return true;
    if (::unlink(safe.c_str()) != 0 && errno != ENOENT)
      return false;
    return !fs::exists(safe, ec) && !fs::is_symlink(safe, ec);
  };
  if (!unlink_allowlisted("recovery_pin.json") || !unlink_allowlisted("recovery_pin.salt")) {
    r.error = "DENIED: recovery secret still present";
    return r;
  }
  r.ok = true;
  return r;
}

PinResult RecoverOwnerPin(std::string_view root,
                          std::string_view secret,
                          std::string_view new_pin) {
  auto chk = CheckRecoverySecret(root, secret);
  if (!chk.ok)
    return chk;
  // Set new PIN first — recovery stays until this succeeds.
  auto set = SetOwnerPin(root, new_pin);
  if (!set.ok)
    return set;
  return ClearRecoverySecret(root);
}

PinResult ConsumeRecoveryAndClearPin(std::string_view root) {
  // Historical name: never delete owner PIN here (that race wiped the device).
  return ClearRecoverySecret(root);
}

namespace {

constexpr char kRecoveryAttestInfo[] = "plna.recovery.attest.v1";

bool WriteRaw32Atomic0600Local(const fs::path& path, const std::vector<uint8_t>& raw32) {
  if (raw32.size() != 32)
    return false;
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  const auto tmp = path.string() + ".tmp";
  fs::remove(tmp, ec);
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return false;
  const ssize_t n = ::write(fd, raw32.data(), 32);
  if (::fchmod(fd, 0600) != 0) {
    ::close(fd);
    fs::remove(tmp, ec);
    return false;
  }
  ::close(fd);
  if (n != 32) {
    fs::remove(tmp, ec);
    return false;
  }
  fs::rename(tmp, path, ec);
  if (ec) {
    fs::remove(tmp, ec);
    return false;
  }
  return true;
}

}  // namespace

bool DeriveRecoveryAttestSeed(std::string_view master_b32, std::vector<uint8_t>* seed32_out) {
  if (!seed32_out || master_b32.size() < 16)
    return false;
  seed32_out->clear();
  const auto mac = plna::crypto::HmacSha512(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(master_b32.data()),
                               master_b32.size()),
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kRecoveryAttestInfo),
                               sizeof(kRecoveryAttestInfo) - 1));
  if (mac.size() < 32)
    return false;
  seed32_out->assign(mac.begin(), mac.begin() + 32);
  return true;
}

PinResult PersistRecoveryAttestPub(std::string_view root, std::string_view master_b32) {
  PinResult r;
  std::vector<uint8_t> seed;
  if (!DeriveRecoveryAttestSeed(master_b32, &seed) || seed.size() != 32) {
    ScrubBytes(&seed);
    r.error = "DENIED: recovery attest derive";
    return r;
  }
  std::vector<uint8_t> pub;
  if (!plna::crypto::PublicKeyFromSeed(seed, pub) || pub.size() != 32) {
    ScrubBytes(&seed);
    ScrubBytes(&pub);
    r.error = "DENIED: recovery attest pubkey";
    return r;
  }
  ScrubBytes(&seed);
  fs::path pub_path;
  if (!JoinUnder(fs::path(std::string(root)),
                 fs::path("data") / "hub" / "keys" / "recovery.pub",
                 &pub_path)) {
    ScrubBytes(&pub);
    r.error = "DENIED: recovery.pub path";
    return r;
  }
  if (!WriteRaw32Atomic0600Local(pub_path, pub)) {
    ScrubBytes(&pub);
    r.error = "DENIED: write recovery.pub";
    return r;
  }
  ScrubBytes(&pub);
  r.ok = true;
  return r;
}

bool LoadRecoveryAttestPub(std::string_view root, std::vector<uint8_t>* pub32_out) {
  if (!pub32_out)
    return false;
  pub32_out->clear();
  fs::path pub_path;
  if (!JoinUnder(fs::path(std::string(root)),
                 fs::path("data") / "hub" / "keys" / "recovery.pub",
                 &pub_path)) {
    return false;
  }
  return plna::crypto::LoadPublicKeyRaw(pub_path.string(), *pub32_out) && pub32_out->size() == 32;
}

}  // namespace plna::harden
