#pragma once

// AEAD_CHACHA20_POLY1305 (RFC 8439, section 2.8).

#include "chacha20.hpp"
#include "poly1305.hpp"
#include <span>

namespace ionet::crypto {

namespace detail {
inline void aead_mac(Poly1305 &mac, std::span<const uint8_t> ad,
                     std::span<const uint8_t> ct) {
  static constexpr uint8_t zeros[16] = {};
  mac.update(ad);
  mac.update(std::span<const uint8_t>(zeros, (16 - ad.size() % 16) % 16));
  mac.update(ct);
  mac.update(std::span<const uint8_t>(zeros, (16 - ct.size() % 16) % 16));
  uint8_t lens[16];
  store64_le(lens, ad.size());
  store64_le(lens + 8, ct.size());
  mac.update(lens);
}

inline Secret<32> poly_key(ChaCha20 &cipher) {
  uint8_t block[64];
  cipher.block(block);
  Secret<32> key;
  std::memcpy(key.data(), block, 32);
  secure_zero(block, sizeof(block));
  return key;
}
} // namespace detail

/// Encrypts `data` in place and returns the 16-byte tag.
inline Poly1305::Tag aead_seal(std::span<const uint8_t, 32> key,
                               std::span<const uint8_t, 12> nonce,
                               std::span<const uint8_t> ad,
                               std::span<uint8_t> data) {
  ChaCha20 cipher(key, nonce, 0);
  Secret<32> pk = detail::poly_key(cipher); // consumes block 0
  cipher.crypt(data);                       // starts at block 1
  Poly1305 mac(pk.view());
  detail::aead_mac(mac, ad, data);
  return mac.finish();
}

/// Verifies the tag and decrypts `data` in place. On failure `data` is
/// left untouched (still ciphertext) and false is returned.
inline bool aead_open(std::span<const uint8_t, 32> key,
                      std::span<const uint8_t, 12> nonce,
                      std::span<const uint8_t> ad, std::span<uint8_t> data,
                      std::span<const uint8_t, 16> tag) {
  ChaCha20 cipher(key, nonce, 0);
  Secret<32> pk = detail::poly_key(cipher);
  Poly1305 mac(pk.view());
  detail::aead_mac(mac, ad, data);
  auto expected = mac.finish();
  if (!ct_equal(expected, tag)) {
    return false;
  }
  cipher.crypt(data);
  return true;
}

} // namespace ionet::crypto
