#pragma once

// LZ4 compression of single buffers (LZ4 block format).
//
// Encoded layout:
//   u8  mode            0 = stored (raw bytes follow), 1 = lz4
//   -- lz4 only --
//   u32 original size   little-endian, >= 1
//   ... LZ4 block       sequences as defined by the LZ4 block format spec
//
// A sequence is a token (high nibble: literal count, low nibble: match length
// minus 4; 15 means "more length bytes follow, each adding up to 255"), the
// literals, a u16 little-endian match offset and the extra match length bytes.
// The last sequence holds literals only. The encoder follows the format's end
// rules (last 5 bytes are literals, no match starts in the last 12 bytes), so
// the block part can be decoded by any LZ4 implementation.
//
// The decoder rejects offsets of zero or before the start of the output,
// truncated streams, trailing bytes, a size that does not match the header and
// outputs larger than its size limit.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace ionet::lz4 {

inline constexpr uint8_t mode_stored = 0;
inline constexpr uint8_t mode_lz4 = 1;

namespace detail {

inline constexpr size_t min_match = 4;
inline constexpr size_t last_literals = 5; // block ends with >= 5 literals
inline constexpr size_t match_guard = 12;  // no match starts in the last 12
inline constexpr size_t max_offset = 65535;

inline uint32_t load32(const uint8_t *p) {
  uint32_t v;
  std::memcpy(&v, p, 4);
  return v;
}

inline void put_length(std::vector<uint8_t> &out, size_t n) {
  while (n >= 255) {
    out.push_back(255);
    n -= 255;
  }
  out.push_back(static_cast<uint8_t>(n));
}

/// Writes literals `lit[0..nlit)` and, if `match_len > 0`, a match.
inline void put_sequence(std::vector<uint8_t> &out, const uint8_t *lit,
                         size_t nlit, size_t offset, size_t match_len) {
  size_t ml = match_len > 0 ? match_len - min_match : 0;
  uint8_t token = static_cast<uint8_t>((std::min<size_t>(nlit, 15) << 4) |
                                       std::min<size_t>(ml, 15));
  out.push_back(token);
  if (nlit >= 15) {
    put_length(out, nlit - 15);
  }
  if (nlit > 0) {
    size_t at = out.size();
    out.resize(at + nlit);
    std::memcpy(out.data() + at, lit, nlit);
  }
  if (match_len == 0) {
    return;
  }
  out.push_back(static_cast<uint8_t>(offset));
  out.push_back(static_cast<uint8_t>(offset >> 8));
  if (ml >= 15) {
    put_length(out, ml - 15);
  }
}

/// Compresses `in` into a raw LZ4 block appended to `out`.
inline void compress_block(std::span<const uint8_t> in,
                           std::vector<uint8_t> &out) {
  const size_t n = in.size();
  const uint8_t *src = in.data();
  size_t anchor = 0;

  if (n > match_guard) {
    // Table size grows with the input: small frames stay cheap.
    int bits = std::clamp(std::bit_width(n) - 1, 8, 16);
    std::vector<int32_t> table(size_t(1) << bits, -1);
    auto hash = [bits](uint32_t v) {
      return (v * 2654435761u) >> (32 - bits);
    };

    const size_t match_end = n - last_literals; // matches end at or before
    const size_t last_start = n - match_guard;  // matches start before
    size_t i = 0;
    while (i < last_start) {
      uint32_t seq = load32(src + i);
      uint32_t h = hash(seq);
      int32_t cand = table[h];
      table[h] = static_cast<int32_t>(i);
      if (cand < 0 || i - size_t(cand) > max_offset ||
          load32(src + cand) != seq) {
        // Skip faster through data that does not compress.
        i += 1 + ((i - anchor) >> 6);
        continue;
      }
      size_t c = size_t(cand);
      size_t len = min_match;
      while (i + len < match_end && src[c + len] == src[i + len]) {
        ++len;
      }
      while (i > anchor && c > 0 && src[i - 1] == src[c - 1]) {
        --i;
        --c;
        ++len;
      }
      put_sequence(out, src + anchor, i - anchor, i - c, len);
      i += len;
      anchor = i;
      if (i - 2 < last_start) {
        table[hash(load32(src + i - 2))] = static_cast<int32_t>(i - 2);
      }
    }
  }
  put_sequence(out, src + anchor, n - anchor, 0, 0);
}

/// Reads an extended length (after a nibble of 15). False on truncation or if
/// the length would pass `cap`.
inline bool read_length(std::span<const uint8_t> in, size_t &pos, size_t &len,
                        size_t cap) {
  for (;;) {
    if (pos >= in.size()) {
      return false;
    }
    uint8_t b = in[pos++];
    len += b;
    if (len > cap) {
      return false;
    }
    if (b != 255) {
      return true;
    }
  }
}

} // namespace detail

/// Compresses `in`. Falls back to stored mode when LZ4 does not help.
inline std::vector<uint8_t> compress(std::span<const uint8_t> in) {
  std::vector<uint8_t> out;
  if (!in.empty() && in.size() <= UINT32_MAX) {
    out.reserve(in.size() / 2 + 16);
    out.push_back(mode_lz4);
    uint32_t n = static_cast<uint32_t>(in.size());
    for (int i = 0; i < 4; ++i) {
      out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    }
    detail::compress_block(in, out);
    if (out.size() < in.size() + 1) {
      return out;
    }
  }
  out.resize(in.size() + 1);
  out[0] = mode_stored;
  if (!in.empty()) {
    std::memcpy(out.data() + 1, in.data(), in.size());
  }
  return out;
}

/// Decompresses `in`. Returns nullopt on malformed input or if the output
/// would exceed `max_size` bytes.
inline std::optional<std::vector<uint8_t>>
decompress(std::span<const uint8_t> in, size_t max_size) {
  if (in.empty()) {
    return std::nullopt;
  }
  if (in[0] == mode_stored) {
    if (in.size() - 1 > max_size) {
      return std::nullopt;
    }
    return std::vector<uint8_t>(in.begin() + 1, in.end());
  }
  if (in[0] != mode_lz4 || in.size() < 6) {
    return std::nullopt;
  }
  size_t n = 0;
  for (int i = 0; i < 4; ++i) {
    n |= size_t(in[1 + i]) << (8 * i);
  }
  // One input byte yields at most 255 output bytes.
  size_t block = in.size() - 5;
  if (n == 0 || n > max_size || n > block * 255) {
    return std::nullopt;
  }

  std::vector<uint8_t> out(n);
  uint8_t *dst = out.data();
  size_t op = 0;
  size_t pos = 5;
  for (;;) {
    if (pos >= in.size()) {
      return std::nullopt; // stream ended after a match
    }
    uint8_t token = in[pos++];

    size_t nlit = token >> 4;
    if (nlit == 15 && !detail::read_length(in, pos, nlit, n - op)) {
      return std::nullopt;
    }
    if (nlit > n - op || nlit > in.size() - pos) {
      return std::nullopt;
    }
    if (nlit > 0) {
      std::memcpy(dst + op, in.data() + pos, nlit);
    }
    op += nlit;
    pos += nlit;
    if (pos == in.size()) {
      break; // last sequence: literals only
    }

    if (in.size() - pos < 2) {
      return std::nullopt;
    }
    size_t offset = size_t(in[pos]) | (size_t(in[pos + 1]) << 8);
    pos += 2;
    if (offset == 0 || offset > op) {
      return std::nullopt;
    }
    size_t len = token & 15;
    if (len == 15 && !detail::read_length(in, pos, len, n - op)) {
      return std::nullopt;
    }
    len += detail::min_match;
    if (len > n - op) {
      return std::nullopt;
    }
    // An offset shorter than the length repeats a pattern. Copy it in chunks
    // that never overlap their source: each chunk doubles what is available.
    const uint8_t *from = dst + op - offset;
    for (size_t done = 0; done < len;) {
      size_t chunk = std::min(len - done, offset + done);
      std::memcpy(dst + op + done, from, chunk);
      done += chunk;
    }
    op += len;
  }
  if (op != n) {
    return std::nullopt;
  }
  return out;
}

} // namespace ionet::lz4
