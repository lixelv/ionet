#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace ionet::crypto {

__extension__ using u128 = unsigned __int128;

inline uint32_t load32_le(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
         (uint32_t(p[3]) << 24);
}

inline uint64_t load64_le(const uint8_t *p) {
  return uint64_t(load32_le(p)) | (uint64_t(load32_le(p + 4)) << 32);
}

inline void store32_le(uint8_t *p, uint32_t v) {
  p[0] = uint8_t(v);
  p[1] = uint8_t(v >> 8);
  p[2] = uint8_t(v >> 16);
  p[3] = uint8_t(v >> 24);
}

inline void store64_le(uint8_t *p, uint64_t v) {
  store32_le(p, uint32_t(v));
  store32_le(p + 4, uint32_t(v >> 32));
}

inline uint32_t load32_be(const uint8_t *p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline void store32_be(uint8_t *p, uint32_t v) {
  p[0] = uint8_t(v >> 24);
  p[1] = uint8_t(v >> 16);
  p[2] = uint8_t(v >> 8);
  p[3] = uint8_t(v);
}

inline void store64_be(uint8_t *p, uint64_t v) {
  store32_be(p, uint32_t(v >> 32));
  store32_be(p + 4, uint32_t(v));
}

/// Overwrites memory in a way the optimizer may not remove.
inline void secure_zero(void *p, size_t n) {
  volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
  while (n--) {
    *v++ = 0;
  }
}

/// Constant-time equality of two equally sized byte ranges.
inline bool ct_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) {
  if (a.size() != b.size()) {
    return false;
  }
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= uint8_t(a[i] ^ b[i]);
  }
  return diff == 0;
}

/// Constant-time check that all bytes are zero.
inline bool ct_is_zero(std::span<const uint8_t> a) {
  uint8_t acc = 0;
  for (uint8_t b : a) {
    acc |= b;
  }
  return acc == 0;
}

/// Fixed-size secret buffer that wipes itself on destruction.
template <size_t N> struct Secret {
  std::array<uint8_t, N> bytes{};

  Secret() = default;
  Secret(const Secret &) = default;
  Secret(Secret &&) = default;
  Secret &operator=(const Secret &) = default;
  Secret &operator=(Secret &&) = default;
  ~Secret() { secure_zero(bytes.data(), N); }

  uint8_t *data() { return bytes.data(); }
  const uint8_t *data() const { return bytes.data(); }
  static constexpr size_t size() { return N; }
  std::span<const uint8_t, N> view() const { return bytes; }
};

} // namespace ionet::crypto
