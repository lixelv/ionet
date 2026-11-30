#pragma once

// SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869).

#include "util.hpp"
#include <array>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

namespace ionet::crypto {

class Sha256 {
public:
  static constexpr size_t digest_size = 32;
  static constexpr size_t block_size = 64;
  using Digest = std::array<uint8_t, digest_size>;

  Sha256() { reset(); }
  ~Sha256() { secure_zero(buf_.data(), buf_.size()); }

  void reset() {
    static constexpr uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                       0xa54ff53a, 0x510e527f, 0x9b05688c,
                                       0x1f83d9ab, 0x5be0cd19};
    std::memcpy(h_, iv, sizeof(h_));
    len_ = 0;
    used_ = 0;
  }

  Sha256 &update(std::span<const uint8_t> data) {
    const uint8_t *p = data.data();
    size_t n = data.size();
    len_ += n;
    if (used_ > 0) {
      size_t take = std::min(n, block_size - used_);
      std::memcpy(buf_.data() + used_, p, take);
      used_ += take;
      p += take;
      n -= take;
      if (used_ < block_size) {
        return *this;
      }
      compress(buf_.data());
      used_ = 0;
    }
    while (n >= block_size) {
      compress(p);
      p += block_size;
      n -= block_size;
    }
    if (n > 0) {
      std::memcpy(buf_.data(), p, n);
      used_ = n;
    }
    return *this;
  }

  Digest finish() {
    uint64_t bits = len_ * 8;
    uint8_t pad[block_size * 2] = {0x80};
    size_t pad_len = (used_ < 56) ? (56 - used_) : (120 - used_);
    store64_be(pad + pad_len, bits);
    update(std::span<const uint8_t>(pad, pad_len + 8));
    Digest out;
    for (int i = 0; i < 8; ++i) {
      store32_be(out.data() + 4 * i, h_[i]);
    }
    reset();
    return out;
  }

  static Digest hash(std::span<const uint8_t> data) {
    Sha256 h;
    h.update(data);
    return h.finish();
  }

private:
  static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

  void compress(const uint8_t *block) {
    static constexpr uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = load32_be(block + 4 * i);
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
    uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = h + s1 + ch + k[i] + w[i];
      uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    h_[5] += f;
    h_[6] += g;
    h_[7] += h;
    secure_zero(w, sizeof(w));
  }

  uint32_t h_[8];
  uint64_t len_ = 0;
  std::array<uint8_t, block_size> buf_{};
  size_t used_ = 0;
};

class HmacSha256 {
public:
  explicit HmacSha256(std::span<const uint8_t> key) {
    uint8_t k[Sha256::block_size] = {};
    if (key.size() > Sha256::block_size) {
      auto d = Sha256::hash(key);
      std::memcpy(k, d.data(), d.size());
    } else if (!key.empty()) {
      std::memcpy(k, key.data(), key.size());
    }
    uint8_t ipad[Sha256::block_size];
    for (size_t i = 0; i < Sha256::block_size; ++i) {
      ipad[i] = uint8_t(k[i] ^ 0x36);
      opad_[i] = uint8_t(k[i] ^ 0x5c);
    }
    inner_.update(ipad);
    secure_zero(k, sizeof(k));
    secure_zero(ipad, sizeof(ipad));
  }

  ~HmacSha256() { secure_zero(opad_, sizeof(opad_)); }

  HmacSha256 &update(std::span<const uint8_t> data) {
    inner_.update(data);
    return *this;
  }

  Sha256::Digest finish() {
    auto ih = inner_.finish();
    Sha256 outer;
    outer.update(opad_).update(ih);
    return outer.finish();
  }

  static Sha256::Digest mac(std::span<const uint8_t> key,
                            std::span<const uint8_t> data) {
    HmacSha256 h(key);
    h.update(data);
    return h.finish();
  }

private:
  Sha256 inner_;
  uint8_t opad_[Sha256::block_size];
};

inline Sha256::Digest hkdf_extract(std::span<const uint8_t> salt,
                                   std::span<const uint8_t> ikm) {
  return HmacSha256::mac(salt, ikm);
}

inline void hkdf_expand(std::span<const uint8_t> prk,
                        std::span<const uint8_t> info, std::span<uint8_t> out) {
  if (out.size() > 255 * Sha256::digest_size) {
    throw std::invalid_argument("hkdf_expand: output too long");
  }
  Sha256::Digest t{};
  size_t t_len = 0;
  size_t pos = 0;
  for (uint8_t counter = 1; pos < out.size(); ++counter) {
    HmacSha256 h(prk);
    h.update(std::span<const uint8_t>(t.data(), t_len));
    h.update(info);
    h.update(std::span<const uint8_t>(&counter, 1));
    t = h.finish();
    t_len = t.size();
    size_t take = std::min(t.size(), out.size() - pos);
    std::memcpy(out.data() + pos, t.data(), take);
    pos += take;
  }
  secure_zero(t.data(), t.size());
}

} // namespace ionet::crypto
