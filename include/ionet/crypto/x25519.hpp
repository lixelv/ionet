#pragma once

// X25519 Diffie-Hellman (RFC 7748). Constant-time Montgomery ladder over
// GF(2^255 - 19) with radix-2^51 limbs.

#include "random.hpp"
#include "util.hpp"
#include <array>
#include <optional>
#include <span>

namespace ionet::crypto {

namespace detail::fe25519 {

using fe = std::array<uint64_t, 5>;
constexpr uint64_t mask51 = (uint64_t(1) << 51) - 1;

inline void carry(fe &h) {
  uint64_t c;
  c = h[0] >> 51; h[0] &= mask51; h[1] += c;
  c = h[1] >> 51; h[1] &= mask51; h[2] += c;
  c = h[2] >> 51; h[2] &= mask51; h[3] += c;
  c = h[3] >> 51; h[3] &= mask51; h[4] += c;
  c = h[4] >> 51; h[4] &= mask51; h[0] += c * 19;
  c = h[0] >> 51; h[0] &= mask51; h[1] += c;
}

inline fe add(const fe &f, const fe &g) {
  fe h;
  for (int i = 0; i < 5; ++i) {
    h[i] = f[i] + g[i];
  }
  carry(h);
  return h;
}

inline fe sub(const fe &f, const fe &g) {
  // Add 4p so limbs never go negative (inputs are carried, limbs < 2^52).
  fe h;
  h[0] = f[0] + 0x1FFFFFFFFFFFB4ULL - g[0];
  for (int i = 1; i < 5; ++i) {
    h[i] = f[i] + 0x1FFFFFFFFFFFFCULL - g[i];
  }
  carry(h);
  return h;
}

inline fe mul(const fe &f, const fe &g) {
  uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
  uint64_t g1_19 = g1 * 19, g2_19 = g2 * 19, g3_19 = g3 * 19, g4_19 = g4 * 19;

  u128 r0 = u128(f0) * g0 + u128(f1) * g4_19 + u128(f2) * g3_19 +
            u128(f3) * g2_19 + u128(f4) * g1_19;
  u128 r1 = u128(f0) * g1 + u128(f1) * g0 + u128(f2) * g4_19 +
            u128(f3) * g3_19 + u128(f4) * g2_19;
  u128 r2 = u128(f0) * g2 + u128(f1) * g1 + u128(f2) * g0 +
            u128(f3) * g4_19 + u128(f4) * g3_19;
  u128 r3 = u128(f0) * g3 + u128(f1) * g2 + u128(f2) * g1 + u128(f3) * g0 +
            u128(f4) * g4_19;
  u128 r4 = u128(f0) * g4 + u128(f1) * g3 + u128(f2) * g2 + u128(f3) * g1 +
            u128(f4) * g0;

  fe h;
  r1 += uint64_t(r0 >> 51); h[0] = uint64_t(r0) & mask51;
  r2 += uint64_t(r1 >> 51); h[1] = uint64_t(r1) & mask51;
  r3 += uint64_t(r2 >> 51); h[2] = uint64_t(r2) & mask51;
  r4 += uint64_t(r3 >> 51); h[3] = uint64_t(r3) & mask51;
  uint64_t c = uint64_t(r4 >> 51); h[4] = uint64_t(r4) & mask51;
  h[0] += c * 19;
  c = h[0] >> 51; h[0] &= mask51; h[1] += c;
  return h;
}

inline fe sq(const fe &f) { return mul(f, f); }

inline fe sqn(fe f, int n) {
  while (n-- > 0) {
    f = sq(f);
  }
  return f;
}

inline fe invert(const fe &z) {
  fe z2 = sq(z);
  fe z9 = mul(sqn(z2, 2), z);
  fe z11 = mul(z9, z2);
  fe z2_5_0 = mul(sq(z11), z9);
  fe z2_10_0 = mul(sqn(z2_5_0, 5), z2_5_0);
  fe z2_20_0 = mul(sqn(z2_10_0, 10), z2_10_0);
  fe z2_40_0 = mul(sqn(z2_20_0, 20), z2_20_0);
  fe z2_50_0 = mul(sqn(z2_40_0, 10), z2_10_0);
  fe z2_100_0 = mul(sqn(z2_50_0, 50), z2_50_0);
  fe z2_200_0 = mul(sqn(z2_100_0, 100), z2_100_0);
  fe z2_250_0 = mul(sqn(z2_200_0, 50), z2_50_0);
  return mul(sqn(z2_250_0, 5), z11);
}

inline void cswap(fe &a, fe &b, uint64_t swap) {
  uint64_t mask = 0 - swap;
  for (int i = 0; i < 5; ++i) {
    uint64_t x = mask & (a[i] ^ b[i]);
    a[i] ^= x;
    b[i] ^= x;
  }
}

inline fe from_bytes(const uint8_t s[32]) {
  fe h;
  h[0] = load64_le(s) & mask51;
  h[1] = (load64_le(s + 6) >> 3) & mask51;
  h[2] = (load64_le(s + 12) >> 6) & mask51;
  h[3] = (load64_le(s + 19) >> 1) & mask51;
  h[4] = (load64_le(s + 24) >> 12) & mask51; // drops bit 255 (RFC 7748)
  return h;
}

inline void to_bytes(uint8_t s[32], fe h) {
  carry(h);
  carry(h);
  // Now h < 2^255 + small. Compute q = 1 iff h >= p, then subtract q*p.
  uint64_t q = (h[0] + 19) >> 51;
  q = (h[1] + q) >> 51;
  q = (h[2] + q) >> 51;
  q = (h[3] + q) >> 51;
  q = (h[4] + q) >> 51;
  h[0] += 19 * q;
  uint64_t c;
  c = h[0] >> 51; h[0] &= mask51; h[1] += c;
  c = h[1] >> 51; h[1] &= mask51; h[2] += c;
  c = h[2] >> 51; h[2] &= mask51; h[3] += c;
  c = h[3] >> 51; h[3] &= mask51; h[4] += c;
  h[4] &= mask51;

  store64_le(s, h[0] | (h[1] << 51));
  store64_le(s + 8, (h[1] >> 13) | (h[2] << 38));
  store64_le(s + 16, (h[2] >> 26) | (h[3] << 25));
  store64_le(s + 24, (h[3] >> 39) | (h[4] << 12));
}

} // namespace detail::fe25519

using PublicKey = std::array<uint8_t, 32>;
using PrivateKey = Secret<32>;
using SharedSecret = Secret<32>;

/// Raw X25519 function: scalar * u. Does not reject low-order results.
inline void x25519_raw(uint8_t out[32], const uint8_t scalar[32],
                       const uint8_t point[32]) {
  using namespace detail::fe25519;
  uint8_t k[32];
  for (int i = 0; i < 32; ++i) {
    k[i] = scalar[i];
  }
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;

  fe x1 = from_bytes(point);
  fe x2 = {1, 0, 0, 0, 0}, z2 = {0, 0, 0, 0, 0};
  fe x3 = x1, z3 = {1, 0, 0, 0, 0};
  const fe a24 = {121665, 0, 0, 0, 0};
  uint64_t swap = 0;

  for (int t = 254; t >= 0; --t) {
    uint64_t bit = (k[t >> 3] >> (t & 7)) & 1;
    swap ^= bit;
    cswap(x2, x3, swap);
    cswap(z2, z3, swap);
    swap = bit;

    fe a = add(x2, z2);
    fe aa = sq(a);
    fe b = sub(x2, z2);
    fe bb = sq(b);
    fe e = sub(aa, bb);
    fe c = add(x3, z3);
    fe d = sub(x3, z3);
    fe da = mul(d, a);
    fe cb = mul(c, b);
    x3 = sq(add(da, cb));
    z3 = mul(x1, sq(sub(da, cb)));
    x2 = mul(aa, bb);
    z2 = mul(e, add(aa, mul(a24, e)));
  }
  cswap(x2, x3, swap);
  cswap(z2, z3, swap);

  to_bytes(out, mul(x2, invert(z2)));
  secure_zero(k, sizeof(k));
}

/// Computes the public key for a private key (scalar * 9).
inline PublicKey x25519_public(const PrivateKey &priv) {
  static constexpr uint8_t base[32] = {9};
  PublicKey pub;
  x25519_raw(pub.data(), priv.data(), base);
  return pub;
}

/// Diffie-Hellman. Returns nullopt when the peer key is a low-order point
/// (the shared secret would be all zeros, RFC 7748 section 6.1).
inline std::optional<SharedSecret> x25519(const PrivateKey &priv,
                                          const PublicKey &peer) {
  SharedSecret out;
  x25519_raw(out.data(), priv.data(), peer.data());
  if (ct_is_zero(out.view())) {
    return std::nullopt;
  }
  return out;
}

struct KeyPair {
  PublicKey public_key{};
  PrivateKey private_key;

  static KeyPair generate() {
    KeyPair kp;
    random_bytes(kp.private_key.bytes);
    kp.public_key = x25519_public(kp.private_key);
    return kp;
  }

  static KeyPair from_private(const PrivateKey &priv) {
    KeyPair kp;
    kp.private_key = priv;
    kp.public_key = x25519_public(priv);
    return kp;
  }
};

} // namespace ionet::crypto
