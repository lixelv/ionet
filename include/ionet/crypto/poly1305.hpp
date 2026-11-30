#pragma once

// Poly1305 one-time authenticator (RFC 8439), 44/44/42-bit limbs.

#include "util.hpp"
#include <array>
#include <cstring>
#include <span>

namespace ionet::crypto {

class Poly1305 {
public:
  static constexpr size_t key_size = 32;
  static constexpr size_t tag_size = 16;
  using Tag = std::array<uint8_t, tag_size>;

  explicit Poly1305(std::span<const uint8_t, key_size> key) {
    uint64_t t0 = load64_le(key.data());
    uint64_t t1 = load64_le(key.data() + 8);
    r_[0] = t0 & 0xffc0fffffffULL;
    r_[1] = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffffULL;
    r_[2] = (t1 >> 24) & 0x00ffffffc0fULL;
    pad_[0] = load64_le(key.data() + 16);
    pad_[1] = load64_le(key.data() + 24);
  }

  Poly1305(const Poly1305 &) = delete;
  Poly1305 &operator=(const Poly1305 &) = delete;

  ~Poly1305() {
    secure_zero(r_, sizeof(r_));
    secure_zero(h_, sizeof(h_));
    secure_zero(pad_, sizeof(pad_));
    secure_zero(buf_, sizeof(buf_));
  }

  Poly1305 &update(std::span<const uint8_t> data) {
    const uint8_t *p = data.data();
    size_t n = data.size();
    if (used_ > 0) {
      size_t take = std::min(n, size_t(16) - used_);
      std::memcpy(buf_ + used_, p, take);
      used_ += take;
      p += take;
      n -= take;
      if (used_ < 16) {
        return *this;
      }
      blocks(buf_, 16, kHiBit);
      used_ = 0;
    }
    size_t full = n & ~size_t(15);
    if (full > 0) {
      blocks(p, full, kHiBit);
      p += full;
      n -= full;
    }
    if (n > 0) {
      std::memcpy(buf_, p, n);
      used_ = n;
    }
    return *this;
  }

  Tag finish() {
    if (used_ > 0) {
      buf_[used_] = 1;
      std::memset(buf_ + used_ + 1, 0, 16 - used_ - 1);
      blocks(buf_, 16, 0);
      used_ = 0;
    }

    constexpr uint64_t m44 = 0xfffffffffffULL;
    constexpr uint64_t m42 = 0x3ffffffffffULL;
    uint64_t h0 = h_[0], h1 = h_[1], h2 = h_[2], c;

    c = h1 >> 44; h1 &= m44; h2 += c;
    c = h2 >> 42; h2 &= m42; h0 += c * 5;
    c = h0 >> 44; h0 &= m44; h1 += c;
    c = h1 >> 44; h1 &= m44; h2 += c;
    c = h2 >> 42; h2 &= m42; h0 += c * 5;
    c = h0 >> 44; h0 &= m44; h1 += c;

    // g = h - p; select g if h >= p.
    uint64_t g0 = h0 + 5;
    c = g0 >> 44; g0 &= m44;
    uint64_t g1 = h1 + c;
    c = g1 >> 44; g1 &= m44;
    uint64_t g2 = h2 + c - (uint64_t(1) << 42);
    c = (g2 >> 63) - 1;
    g0 &= c; g1 &= c; g2 &= c;
    c = ~c;
    h0 = (h0 & c) | g0;
    h1 = (h1 & c) | g1;
    h2 = (h2 & c) | g2;

    uint64_t t0 = pad_[0], t1 = pad_[1];
    h0 += t0 & m44;
    c = h0 >> 44; h0 &= m44;
    h1 += (((t0 >> 44) | (t1 << 20)) & m44) + c;
    c = h1 >> 44; h1 &= m44;
    h2 += ((t1 >> 24) & m42) + c;
    h2 &= m42;

    Tag tag;
    store64_le(tag.data(), h0 | (h1 << 44));
    store64_le(tag.data() + 8, (h1 >> 20) | (h2 << 24));
    return tag;
  }

private:
  static constexpr uint64_t kHiBit = uint64_t(1) << 40;

  void blocks(const uint8_t *m, size_t len, uint64_t hibit) {
    constexpr uint64_t m44 = 0xfffffffffffULL;
    constexpr uint64_t m42 = 0x3ffffffffffULL;
    uint64_t r0 = r_[0], r1 = r_[1], r2 = r_[2];
    uint64_t s1 = r1 * (5 << 2), s2 = r2 * (5 << 2);
    uint64_t h0 = h_[0], h1 = h_[1], h2 = h_[2];

    while (len >= 16) {
      uint64_t t0 = load64_le(m), t1 = load64_le(m + 8);
      h0 += t0 & m44;
      h1 += ((t0 >> 44) | (t1 << 20)) & m44;
      h2 += (((t1 >> 24)) & m42) | hibit;

      u128 d0 = u128(h0) * r0 + u128(h1) * s2 + u128(h2) * s1;
      u128 d1 = u128(h0) * r1 + u128(h1) * r0 + u128(h2) * s2;
      u128 d2 = u128(h0) * r2 + u128(h1) * r1 + u128(h2) * r0;

      uint64_t c = uint64_t(d0 >> 44);
      h0 = uint64_t(d0) & m44;
      d1 += c;
      c = uint64_t(d1 >> 44);
      h1 = uint64_t(d1) & m44;
      d2 += c;
      c = uint64_t(d2 >> 42);
      h2 = uint64_t(d2) & m42;
      h0 += c * 5;
      c = h0 >> 44;
      h0 &= m44;
      h1 += c;

      m += 16;
      len -= 16;
    }
    h_[0] = h0;
    h_[1] = h1;
    h_[2] = h2;
  }

  uint64_t r_[3];
  uint64_t h_[3] = {0, 0, 0};
  uint64_t pad_[2];
  uint8_t buf_[16] = {};
  size_t used_ = 0;
};

} // namespace ionet::crypto
