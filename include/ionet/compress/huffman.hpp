#pragma once

// Canonical Huffman coding of single buffers.
//
// Encoded layout:
//   u8  mode            0 = stored (raw bytes follow), 1 = huffman
//   -- huffman only --
//   u32 original size   little-endian, >= 1
//   u8  table kind      0 = dense: 128 bytes, two 4-bit code lengths per byte
//                       1 = sparse: u8 (count-1), then count x (symbol, length)
//   ... bitstream       codes MSB-first, last byte zero-padded
//
// Code lengths are limited to 15 bits. The decoder rejects malformed tables,
// truncated streams, trailing bytes and outputs larger than its size limit.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <queue>
#include <span>
#include <vector>

namespace ionet::huffman {

inline constexpr int max_code_len = 15;
inline constexpr uint8_t mode_stored = 0;
inline constexpr uint8_t mode_huffman = 1;

namespace detail {

using Lengths = std::array<uint8_t, 256>;

/// Huffman code lengths for the given frequencies (0 for unused symbols).
inline Lengths build_lengths(std::array<uint64_t, 256> freq) {
  for (;;) {
    struct Node {
      uint64_t weight;
      int parent;
    };
    std::vector<Node> nodes;
    std::array<int, 256> leaf{};
    using Item = std::pair<uint64_t, int>; // weight, node index
    std::priority_queue<Item, std::vector<Item>, std::greater<>> heap;
    for (int s = 0; s < 256; ++s) {
      leaf[s] = -1;
      if (freq[s] > 0) {
        leaf[s] = static_cast<int>(nodes.size());
        heap.emplace(freq[s], leaf[s]);
        nodes.push_back({freq[s], -1});
      }
    }

    Lengths len{};
    if (nodes.size() == 1) {
      for (int s = 0; s < 256; ++s) {
        if (leaf[s] >= 0) {
          len[s] = 1;
        }
      }
      return len;
    }

    while (heap.size() > 1) {
      auto [wa, a] = heap.top();
      heap.pop();
      auto [wb, b] = heap.top();
      heap.pop();
      int parent = static_cast<int>(nodes.size());
      nodes.push_back({wa + wb, -1});
      nodes[a].parent = parent;
      nodes[b].parent = parent;
      heap.emplace(wa + wb, parent);
    }

    int longest = 0;
    for (int s = 0; s < 256; ++s) {
      if (leaf[s] < 0) {
        continue;
      }
      int depth = 0;
      for (int n = leaf[s]; nodes[n].parent >= 0; n = nodes[n].parent) {
        ++depth;
      }
      len[s] = static_cast<uint8_t>(std::min(depth, 255));
      longest = std::max(longest, depth);
    }
    if (longest <= max_code_len) {
      return len;
    }
    // Too deep: flatten the distribution and try again.
    for (auto &f : freq) {
      if (f > 0) {
        f = (f + 1) / 2;
      }
    }
  }
}

/// Canonical codes from lengths (RFC 1951 style).
inline std::array<uint16_t, 256> canonical_codes(const Lengths &len) {
  std::array<int, max_code_len + 2> count{};
  for (uint8_t l : len) {
    if (l > 0) {
      ++count[l];
    }
  }
  std::array<int, max_code_len + 2> next{};
  int code = 0;
  for (int bits = 1; bits <= max_code_len; ++bits) {
    code = (code + count[bits - 1]) << 1;
    next[bits] = code;
  }
  std::array<uint16_t, 256> codes{};
  for (int s = 0; s < 256; ++s) {
    if (len[s] > 0) {
      codes[s] = static_cast<uint16_t>(next[len[s]]++);
    }
  }
  return codes;
}

/// Decoding tables; nullopt if the lengths do not form a valid prefix code.
struct Decoder {
  std::array<int, max_code_len + 1> count{};
  std::vector<uint8_t> symbols; // ordered by (length, symbol)

  static std::optional<Decoder> make(const Lengths &len) {
    Decoder d;
    int used = 0;
    for (uint8_t l : len) {
      if (l > max_code_len) {
        return std::nullopt;
      }
      if (l > 0) {
        ++d.count[l];
        ++used;
      }
    }
    if (used == 0) {
      return std::nullopt;
    }
    // Kraft sum: must be exactly 1, or a single symbol with a 1-bit code.
    uint32_t kraft = 0;
    for (int l = 1; l <= max_code_len; ++l) {
      kraft += uint32_t(d.count[l]) << (max_code_len - l);
    }
    bool complete = kraft == (1u << max_code_len);
    bool single = used == 1 && d.count[1] == 1;
    if (!complete && !single) {
      return std::nullopt;
    }
    for (int l = 1; l <= max_code_len; ++l) {
      for (int s = 0; s < 256; ++s) {
        if (len[s] == l) {
          d.symbols.push_back(static_cast<uint8_t>(s));
        }
      }
    }
    return d;
  }
};

} // namespace detail

/// Compresses `in`. Falls back to stored mode when Huffman does not help.
inline std::vector<uint8_t> compress(std::span<const uint8_t> in) {
  std::vector<uint8_t> stored(in.size() + 1);
  stored[0] = mode_stored;
  if (!in.empty()) {
    std::memcpy(stored.data() + 1, in.data(), in.size());
  }
  if (in.empty() || in.size() > UINT32_MAX) {
    return stored;
  }

  std::array<uint64_t, 256> freq{};
  for (uint8_t b : in) {
    ++freq[b];
  }
  auto len = detail::build_lengths(freq);
  auto codes = detail::canonical_codes(len);

  uint64_t bits = 0;
  int used = 0;
  for (int s = 0; s < 256; ++s) {
    bits += freq[s] * len[s];
    used += len[s] > 0;
  }
  size_t dense_table = 1 + 128;
  size_t sparse_table = 1 + 1 + 2 * size_t(used);
  bool sparse = sparse_table < dense_table;
  size_t total = 1 + 4 + (sparse ? sparse_table : dense_table) + (bits + 7) / 8;
  if (total >= stored.size()) {
    return stored;
  }

  std::vector<uint8_t> out;
  out.reserve(total);
  out.push_back(mode_huffman);
  uint32_t n = static_cast<uint32_t>(in.size());
  for (int i = 0; i < 4; ++i) {
    out.push_back(static_cast<uint8_t>(n >> (8 * i)));
  }
  if (sparse) {
    out.push_back(1);
    out.push_back(static_cast<uint8_t>(used - 1));
    for (int s = 0; s < 256; ++s) {
      if (len[s] > 0) {
        out.push_back(static_cast<uint8_t>(s));
        out.push_back(len[s]);
      }
    }
  } else {
    out.push_back(0);
    for (int s = 0; s < 256; s += 2) {
      out.push_back(static_cast<uint8_t>(len[s] | (len[s + 1] << 4)));
    }
  }

  uint32_t acc = 0;
  int acc_bits = 0;
  for (uint8_t b : in) {
    acc = (acc << len[b]) | codes[b];
    acc_bits += len[b];
    while (acc_bits >= 8) {
      acc_bits -= 8;
      out.push_back(static_cast<uint8_t>(acc >> acc_bits));
    }
    acc &= (1u << acc_bits) - 1;
  }
  if (acc_bits > 0) {
    out.push_back(static_cast<uint8_t>(acc << (8 - acc_bits)));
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
  if (in[0] != mode_huffman || in.size() < 6) {
    return std::nullopt;
  }

  size_t pos = 1;
  uint32_t n = 0;
  for (int i = 0; i < 4; ++i) {
    n |= uint32_t(in[pos++]) << (8 * i);
  }
  if (n == 0 || n > max_size) {
    return std::nullopt;
  }

  detail::Lengths len{};
  uint8_t kind = in[pos++];
  if (kind == 0) {
    if (in.size() - pos < 128) {
      return std::nullopt;
    }
    for (int s = 0; s < 256; s += 2) {
      len[s] = in[pos] & 0x0f;
      len[s + 1] = in[pos] >> 4;
      ++pos;
    }
  } else if (kind == 1) {
    if (pos >= in.size()) {
      return std::nullopt;
    }
    size_t used = size_t(in[pos++]) + 1;
    if (in.size() - pos < 2 * used) {
      return std::nullopt;
    }
    for (size_t i = 0; i < used; ++i) {
      uint8_t s = in[pos++];
      uint8_t l = in[pos++];
      if (l == 0 || len[s] != 0) {
        return std::nullopt; // duplicate or empty entry
      }
      len[s] = l;
    }
  } else {
    return std::nullopt;
  }

  auto dec = detail::Decoder::make(len);
  if (!dec) {
    return std::nullopt;
  }

  // Every symbol needs at least one bit.
  size_t stream = in.size() - pos;
  if (uint64_t(n) > uint64_t(stream) * 8) {
    return std::nullopt;
  }

  std::vector<uint8_t> out;
  out.reserve(n);
  size_t bitpos = 0;
  const size_t total_bits = stream * 8;
  const uint8_t *data = in.data() + pos;
  while (out.size() < n) {
    int code = 0, first = 0, index = 0;
    bool found = false;
    for (int l = 1; l <= max_code_len; ++l) {
      if (bitpos >= total_bits) {
        return std::nullopt;
      }
      code |= (data[bitpos >> 3] >> (7 - (bitpos & 7))) & 1;
      ++bitpos;
      int count = dec->count[l];
      if (code < first + count) {
        out.push_back(dec->symbols[size_t(index + code - first)]);
        found = true;
        break;
      }
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    if (!found) {
      return std::nullopt;
    }
  }
  if ((bitpos + 7) / 8 != stream) {
    return std::nullopt; // trailing bytes
  }
  return out;
}

} // namespace ionet::huffman
