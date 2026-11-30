#pragma once

// ChaCha20 stream cipher (RFC 8439, 96-bit nonce, 32-bit block counter).

#include "util.hpp"
#include <cstring>
#include <span>

namespace ionet::crypto {

class ChaCha20 {
public:
  static constexpr size_t key_size = 32;
  static constexpr size_t nonce_size = 12;
  static constexpr size_t block_size = 64;

  ChaCha20(std::span<const uint8_t, key_size> key,
           std::span<const uint8_t, nonce_size> nonce, uint32_t counter = 0) {
    state_[0] = 0x61707865;
    state_[1] = 0x3320646e;
    state_[2] = 0x79622d32;
    state_[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i) {
      state_[4 + i] = load32_le(key.data() + 4 * i);
    }
    state_[12] = counter;
    for (int i = 0; i < 3; ++i) {
      state_[13 + i] = load32_le(nonce.data() + 4 * i);
    }
  }

  ChaCha20(const ChaCha20 &) = delete;
  ChaCha20 &operator=(const ChaCha20 &) = delete;

  ~ChaCha20() {
    secure_zero(state_, sizeof(state_));
    secure_zero(ks_, sizeof(ks_));
  }

  /// Produces the next 64-byte keystream block and advances the counter.
  void block(uint8_t out[block_size]) {
    uint32_t x[16];
    std::memcpy(x, state_, sizeof(x));
    for (int i = 0; i < 10; ++i) {
      quarter(x[0], x[4], x[8], x[12]);
      quarter(x[1], x[5], x[9], x[13]);
      quarter(x[2], x[6], x[10], x[14]);
      quarter(x[3], x[7], x[11], x[15]);
      quarter(x[0], x[5], x[10], x[15]);
      quarter(x[1], x[6], x[11], x[12]);
      quarter(x[2], x[7], x[8], x[13]);
      quarter(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; ++i) {
      store32_le(out + 4 * i, x[i] + state_[i]);
    }
    secure_zero(x, sizeof(x));
    ++state_[12];
  }

  /// XORs the keystream into `data` (encryption and decryption are the same).
  void crypt(std::span<uint8_t> data) {
    for (uint8_t &b : data) {
      if (ks_pos_ == block_size) {
        block(ks_);
        ks_pos_ = 0;
      }
      b ^= ks_[ks_pos_++];
    }
  }

private:
  static uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

  static void quarter(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d) {
    a += b;
    d = rotl(d ^ a, 16);
    c += d;
    b = rotl(b ^ c, 12);
    a += b;
    d = rotl(d ^ a, 8);
    c += d;
    b = rotl(b ^ c, 7);
  }

  uint32_t state_[16];
  uint8_t ks_[block_size] = {};
  size_t ks_pos_ = block_size;
};

} // namespace ionet::crypto
