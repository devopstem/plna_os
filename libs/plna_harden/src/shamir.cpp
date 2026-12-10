#include "plna/harden/shamir.hpp"

#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace plna::harden {
namespace {

// GF(2^8) mul with Rijndael/AES reduction polynomial 0x11b.
uint8_t GfMul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; ++i) {
    if (b & 1)
      p = static_cast<uint8_t>(p ^ a);
    const bool hi = (a & 0x80) != 0;
    a = static_cast<uint8_t>(a << 1);
    if (hi)
      a = static_cast<uint8_t>(a ^ 0x1b);
    b = static_cast<uint8_t>(b >> 1);
  }
  return p;
}

uint8_t GfInv(uint8_t a) {
  if (a == 0)
    return 0;
  // a^(2^8-2) = a^254 via square-and-multiply (LSB→MSB of exponent).
  uint8_t r = 1;
  uint8_t x = a;
  for (int bit = 0; bit < 8; ++bit) {
    if ((254 >> bit) & 1)
      r = GfMul(r, x);
    x = GfMul(x, x);
  }
  return r;
}

uint8_t GfDiv(uint8_t a, uint8_t b) {
  return GfMul(a, GfInv(b));
}

bool FillRandom(std::span<uint8_t> out) {
  if (out.empty())
    return true;
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return false;
  size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n <= 0) {
      ::close(fd);
      return false;
    }
    off += static_cast<size_t>(n);
  }
  ::close(fd);
  return true;
}

uint8_t EvalPoly(std::span<const uint8_t> coeffs, uint8_t x) {
  // coeffs[0]=secret byte, coeffs[1]=a1, ... Horner.
  uint8_t y = 0;
  for (size_t i = coeffs.size(); i > 0; --i) {
    y = static_cast<uint8_t>(GfMul(y, x) ^ coeffs[i - 1]);
  }
  return y;
}

}  // namespace

bool ShamirSplit(std::span<const uint8_t> secret,
                 int threshold,
                 int n,
                 std::vector<ShamirShare>* out,
                 std::string* error) {
  auto fail = [&](const char* msg) {
    if (error)
      *error = msg;
    if (out)
      out->clear();
    return false;
  };
  if (!out)
    return fail("DENIED: shamir out required");
  out->clear();
  if (secret.empty() || secret.size() > 64) {
    return fail("DENIED: shamir secret length");
  }
  if (n < 2 || n > 16 || threshold < 2 || threshold > n) {
    return fail("DENIED: shamir threshold/n");
  }

  out->resize(static_cast<size_t>(n));
  for (int i = 0; i < n; ++i) {
    (*out)[static_cast<size_t>(i)].index = static_cast<uint8_t>(i + 1);
    (*out)[static_cast<size_t>(i)].y.assign(secret.size(), 0);
  }

  auto scrub_out = [&]() {
    for (auto& sh : *out) {
      if (!sh.y.empty()) {
        explicit_bzero(sh.y.data(), sh.y.size());
        sh.y.clear();
      }
    }
    out->clear();
  };

  std::vector<uint8_t> coeffs(static_cast<size_t>(threshold));
  for (size_t b = 0; b < secret.size(); ++b) {
    coeffs[0] = secret[b];
    if (threshold > 1) {
      if (!FillRandom(std::span<uint8_t>(coeffs.data() + 1, static_cast<size_t>(threshold - 1)))) {
        explicit_bzero(coeffs.data(), coeffs.size());
        scrub_out();
        return fail("DENIED: urandom failed");
      }
      // Non-zero leading coefficient so degree is exact.
      while (coeffs[static_cast<size_t>(threshold - 1)] == 0) {
        if (!FillRandom(
                std::span<uint8_t>(coeffs.data() + static_cast<size_t>(threshold - 1), 1))) {
          explicit_bzero(coeffs.data(), coeffs.size());
          scrub_out();
          return fail("DENIED: urandom failed");
        }
      }
    }
    for (int i = 0; i < n; ++i) {
      const uint8_t x = static_cast<uint8_t>(i + 1);
      (*out)[static_cast<size_t>(i)].y[b] = EvalPoly(coeffs, x);
    }
  }
  explicit_bzero(coeffs.data(), coeffs.size());
  return true;
}

bool ShamirCombine(std::span<const ShamirShare> shares,
                   int threshold,
                   std::vector<uint8_t>* secret_out,
                   std::string* error) {
  auto fail = [&](const char* msg) {
    if (error)
      *error = msg;
    if (secret_out)
      secret_out->clear();
    return false;
  };
  if (!secret_out)
    return fail("DENIED: shamir secret_out required");
  secret_out->clear();
  if (threshold < 2 || static_cast<int>(shares.size()) < threshold) {
    return fail("DENIED: shamir need threshold shares");
  }
  if (shares[0].y.empty() || shares[0].y.size() > 64) {
    return fail("DENIED: shamir share length");
  }
  const size_t len = shares[0].y.size();
  bool seen[17] = {};
  for (size_t i = 0; i < shares.size(); ++i) {
    const auto& s = shares[i];
    if (s.index < 1 || s.index > 16)
      return fail("DENIED: shamir bad index");
    if (seen[s.index])
      return fail("DENIED: shamir duplicate index");
    seen[s.index] = true;
    if (s.y.size() != len)
      return fail("DENIED: shamir length mismatch");
  }

  // Use first `threshold` shares only (caller may pass extras; still OK).
  const size_t t = static_cast<size_t>(threshold);
  secret_out->assign(len, 0);
  for (size_t b = 0; b < len; ++b) {
    uint8_t acc = 0;
    for (size_t i = 0; i < t; ++i) {
      uint8_t num = 1;
      uint8_t den = 1;
      const uint8_t xi = shares[i].index;
      for (size_t j = 0; j < t; ++j) {
        if (i == j)
          continue;
        const uint8_t xj = shares[j].index;
        // (0 - xj) = xj in char-2; (xi - xj) = xi XOR xj.
        num = GfMul(num, xj);
        den = GfMul(den, static_cast<uint8_t>(xi ^ xj));
      }
      if (den == 0) {
        secret_out->clear();
        return fail("DENIED: shamir singular");
      }
      const uint8_t li = GfDiv(num, den);
      acc = static_cast<uint8_t>(acc ^ GfMul(shares[i].y[b], li));
    }
    (*secret_out)[b] = acc;
  }
  return true;
}

}  // namespace plna::harden
