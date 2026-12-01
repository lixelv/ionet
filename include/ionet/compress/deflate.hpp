#pragma once

// DEFLATE (RFC 1951) compression of single buffers.
//
// The output is a raw DEFLATE stream with no zlib or gzip wrapper, so it is
// readable by any inflate implementation (zlib with windowBits = -15), and the
// decoder accepts streams written by any deflate implementation.
//
// Encoder: LZ77 over a 32 KiB window with hash chains and one-step lazy
// matching. Every block of up to 16384 symbols is written as stored, fixed
// Huffman or dynamic Huffman, whichever is smallest.
//
// Decoder: all three block types. It rejects invalid or oversubscribed codes,
// distances before the start of the output, truncated streams, trailing bytes
// after the final block and outputs larger than its size limit.

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <optional>
#include <queue>
#include <span>
#include <vector>

namespace ionet::deflate {

namespace detail {

inline constexpr int max_bits = 15;      // longest literal/length/distance code
inline constexpr int max_clen_bits = 7;  // longest code length code
inline constexpr size_t window = 32768;
inline constexpr size_t min_match = 3;
inline constexpr size_t max_match = 258;
inline constexpr size_t max_chain = 128;   // candidates checked per position
inline constexpr size_t lazy_limit = 32;   // matches this long are taken at once
inline constexpr size_t block_symbols = 16384;

inline constexpr uint16_t len_base[29] = {
    3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
    31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
inline constexpr uint8_t len_extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
                                          1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                                          4, 4, 4, 4, 5, 5, 5, 5, 0};
inline constexpr uint16_t dist_base[30] = {
    1,   2,   3,   4,   5,   7,    9,    13,   17,   25,
    33,  49,  65,  97,  129, 193,  257,  385,  513,  769,
    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
inline constexpr uint8_t dist_extra[30] = {0, 0, 0, 0, 1, 1, 2,  2,  3,  3,
                                           4, 4, 5, 5, 6, 6, 7,  7,  8,  8,
                                           9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
inline constexpr uint8_t clen_order[19] = {16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                           11, 4,  12, 3, 13, 2, 14, 1, 15};

// ---- Huffman codes for the encoder -----------------------------------------

/// Code lengths (at most `limit` bits) for the given frequencies.
inline std::vector<uint8_t> build_lengths(std::vector<uint64_t> freq,
                                          int limit) {
  const size_t n = freq.size();
  for (;;) {
    struct Node {
      uint64_t weight;
      int parent;
    };
    std::vector<Node> nodes;
    std::vector<int> leaf(n, -1);
    using Item = std::pair<uint64_t, int>; // weight, node index
    std::priority_queue<Item, std::vector<Item>, std::greater<>> heap;
    for (size_t s = 0; s < n; ++s) {
      if (freq[s] > 0) {
        leaf[s] = static_cast<int>(nodes.size());
        heap.emplace(freq[s], leaf[s]);
        nodes.push_back({freq[s], -1});
      }
    }

    std::vector<uint8_t> len(n, 0);
    if (nodes.size() == 1) {
      for (size_t s = 0; s < n; ++s) {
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
      nodes[size_t(a)].parent = parent;
      nodes[size_t(b)].parent = parent;
      heap.emplace(wa + wb, parent);
    }

    int longest = 0;
    for (size_t s = 0; s < n; ++s) {
      if (leaf[s] < 0) {
        continue;
      }
      int depth = 0;
      for (int k = leaf[s]; nodes[size_t(k)].parent >= 0;
           k = nodes[size_t(k)].parent) {
        ++depth;
      }
      len[s] = static_cast<uint8_t>(std::min(depth, 255));
      longest = std::max(longest, depth);
    }
    if (longest <= limit) {
      return len;
    }
    for (auto &f : freq) { // too deep: flatten and retry
      if (f > 0) {
        f = (f + 1) / 2;
      }
    }
  }
}

/// Canonical codes for `len`, bit-reversed because DEFLATE sends Huffman
/// codes starting from their most significant bit into an LSB-first stream.
inline std::vector<uint16_t> reversed_codes(const std::vector<uint8_t> &len) {
  std::array<int, max_bits + 2> count{};
  for (uint8_t l : len) {
    ++count[l];
  }
  count[0] = 0;
  std::array<int, max_bits + 2> next{};
  int code = 0;
  for (int bits = 1; bits <= max_bits; ++bits) {
    code = (code + count[size_t(bits - 1)]) << 1;
    next[size_t(bits)] = code;
  }
  std::vector<uint16_t> codes(len.size(), 0);
  for (size_t s = 0; s < len.size(); ++s) {
    if (len[s] == 0) {
      continue;
    }
    int c = next[len[s]]++;
    int r = 0;
    for (int b = 0; b < len[s]; ++b) {
      r = (r << 1) | ((c >> b) & 1);
    }
    codes[s] = static_cast<uint16_t>(r);
  }
  return codes;
}

/// Gives a second symbol a nonzero count when fewer than two are used, so
/// every transmitted code is complete (old inflaters reject incomplete ones).
inline void ensure_two_symbols(std::vector<uint64_t> &freq) {
  size_t used = 0;
  for (uint64_t f : freq) {
    used += f > 0;
  }
  for (size_t s = 0; used < 2 && s < freq.size(); ++s) {
    if (freq[s] == 0) {
      freq[s] = 1;
      ++used;
    }
  }
}

struct FixedCodes {
  std::vector<uint8_t> lit_len, dist_len; // 288 and 32 entries
  std::vector<uint16_t> lit_code, dist_code;
};

inline const FixedCodes &fixed_codes() {
  static const FixedCodes f = [] {
    FixedCodes c;
    c.lit_len.assign(288, 8);
    std::fill(c.lit_len.begin() + 144, c.lit_len.begin() + 256, 9);
    std::fill(c.lit_len.begin() + 256, c.lit_len.begin() + 280, 7);
    c.dist_len.assign(32, 5);
    c.lit_code = reversed_codes(c.lit_len);
    c.dist_code = reversed_codes(c.dist_len);
    return c;
  }();
  return f;
}

inline int length_code(size_t len) {
  return int(std::upper_bound(std::begin(len_base), std::end(len_base), len) -
             std::begin(len_base)) - 1;
}

inline int distance_code(size_t dist) {
  return int(std::upper_bound(std::begin(dist_base), std::end(dist_base),
                              dist) - std::begin(dist_base)) - 1;
}

// ---- bit stream ---------------------------------------------------------------

struct BitWriter {
  std::vector<uint8_t> &out;
  uint64_t acc = 0;
  int count = 0;

  void put(uint32_t value, int bits) {
    acc |= uint64_t(value) << count;
    count += bits;
    while (count >= 8) {
      out.push_back(static_cast<uint8_t>(acc));
      acc >>= 8;
      count -= 8;
    }
  }
  void align() {
    if (count > 0) {
      out.push_back(static_cast<uint8_t>(acc));
    }
    acc = 0;
    count = 0;
  }
};

struct BitReader {
  std::span<const uint8_t> in;
  size_t pos = 0;
  uint64_t buf = 0;
  int count = 0;
  bool bad = false; ///< set when reading past the end; reads then return 0

  uint32_t bits(int need) {
    while (count < need) {
      if (pos >= in.size()) {
        bad = true;
        return 0;
      }
      buf |= uint64_t(in[pos++]) << count;
      count += 8;
    }
    uint32_t v = static_cast<uint32_t>(buf & ((uint64_t(1) << need) - 1));
    buf >>= need;
    count -= need;
    return v;
  }
  /// Drops the rest of the current byte.
  void align() {
    buf = 0;
    count = 0;
  }
};

// ---- encoder --------------------------------------------------------------

struct Token {
  uint16_t value; ///< literal byte, or match length
  uint16_t dist;  ///< 0 for a literal
};

/// Writes one block for `tokens`, which encode the bytes `raw`.
inline void write_block(BitWriter &bw, std::span<const Token> tokens,
                        std::span<const uint8_t> raw, bool final) {
  std::vector<uint64_t> lf(286, 0), df(30, 0);
  uint64_t extra_bits = 0;
  for (const Token &t : tokens) {
    if (t.dist == 0) {
      ++lf[t.value];
      continue;
    }
    int lc = length_code(t.value), dc = distance_code(t.dist);
    ++lf[size_t(257 + lc)];
    ++df[size_t(dc)];
    extra_bits += len_extra[lc] + dist_extra[dc];
  }
  lf[256] = 1;

  // Fixed Huffman cost.
  const FixedCodes &fx = fixed_codes();
  uint64_t fixed_bits = 3 + extra_bits;
  for (size_t s = 0; s < lf.size(); ++s) {
    fixed_bits += lf[s] * fx.lit_len[s];
  }
  for (size_t s = 0; s < df.size(); ++s) {
    fixed_bits += df[s] * 5;
  }

  // Dynamic Huffman codes and cost.
  auto lf_build = lf, df_build = df;
  ensure_two_symbols(lf_build);
  ensure_two_symbols(df_build);
  auto llen = build_lengths(lf_build, max_bits);
  auto dlen = build_lengths(df_build, max_bits);
  size_t hlit = 286, hdist = 30;
  while (hlit > 257 && llen[hlit - 1] == 0) {
    --hlit;
  }
  while (hdist > 1 && dlen[hdist - 1] == 0) {
    --hdist;
  }
  std::vector<uint8_t> all(llen.begin(), llen.begin() + long(hlit));
  all.insert(all.end(), dlen.begin(), dlen.begin() + long(hdist));

  // Run-length code the lengths: 16 repeats the previous length 3-6 times,
  // 17 and 18 write 3-10 and 11-138 zeros.
  struct Rle {
    uint8_t sym, extra;
  };
  std::vector<Rle> rle;
  for (size_t i = 0; i < all.size();) {
    uint8_t l = all[i];
    size_t run = 1;
    while (i + run < all.size() && all[i + run] == l) {
      ++run;
    }
    i += run;
    if (l == 0) {
      while (run >= 11) {
        size_t r = std::min<size_t>(run, 138);
        rle.push_back({18, uint8_t(r - 11)});
        run -= r;
      }
      if (run >= 3) {
        rle.push_back({17, uint8_t(run - 3)});
        run = 0;
      }
    } else {
      rle.push_back({l, 0});
      --run;
      while (run >= 3) {
        size_t r = std::min<size_t>(run, 6);
        rle.push_back({16, uint8_t(r - 3)});
        run -= r;
      }
    }
    for (; run > 0; --run) {
      rle.push_back({l, 0});
    }
  }
  std::vector<uint64_t> cf(19, 0);
  for (const Rle &r : rle) {
    ++cf[r.sym];
  }
  ensure_two_symbols(cf);
  auto clen = build_lengths(cf, max_clen_bits);
  size_t hclen = 19;
  while (hclen > 4 && clen[clen_order[hclen - 1]] == 0) {
    --hclen;
  }
  static constexpr int rle_extra[19] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 2, 3, 7};
  uint64_t dynamic_bits = 3 + 14 + 3 * hclen + extra_bits;
  for (const Rle &r : rle) {
    dynamic_bits += clen[r.sym] + uint64_t(rle_extra[r.sym]);
  }
  for (size_t s = 0; s < lf.size(); ++s) {
    dynamic_bits += lf[s] * llen[s];
  }
  for (size_t s = 0; s < df.size(); ++s) {
    dynamic_bits += df[s] * dlen[s];
  }

  // Stored cost: header, padding, LEN/NLEN per 65535-byte chunk.
  size_t chunks = std::max<size_t>(1, (raw.size() + 65534) / 65535);
  uint64_t stored_bits = chunks * (3 + 7 + 32) + uint64_t(raw.size()) * 8;

  if (stored_bits <= fixed_bits && stored_bits <= dynamic_bits) {
    for (size_t c = 0, at = 0; c < chunks; ++c) {
      size_t len = std::min<size_t>(raw.size() - at, 65535);
      bw.put(final && c + 1 == chunks, 1);
      bw.put(0, 2);
      bw.align();
      bw.put(uint32_t(len), 16);
      bw.put(uint32_t(~len & 0xffff), 16);
      bw.out.insert(bw.out.end(), raw.begin() + long(at),
                    raw.begin() + long(at + len));
      at += len;
    }
    return;
  }

  auto emit = [&](const std::vector<uint8_t> &ll,
                  const std::vector<uint16_t> &lc,
                  const std::vector<uint8_t> &dl,
                  const std::vector<uint16_t> &dc) {
    for (const Token &t : tokens) {
      if (t.dist == 0) {
        bw.put(lc[t.value], ll[t.value]);
        continue;
      }
      int l = length_code(t.value);
      bw.put(lc[size_t(257 + l)], ll[size_t(257 + l)]);
      if (len_extra[l]) {
        bw.put(uint32_t(t.value - len_base[l]), len_extra[l]);
      }
      int d = distance_code(t.dist);
      bw.put(dc[size_t(d)], dl[size_t(d)]);
      if (dist_extra[d]) {
        bw.put(uint32_t(t.dist - dist_base[d]), dist_extra[d]);
      }
    }
    bw.put(lc[256], ll[256]);
  };

  if (fixed_bits <= dynamic_bits) {
    bw.put(final, 1);
    bw.put(1, 2);
    emit(fx.lit_len, fx.lit_code, fx.dist_len, fx.dist_code);
    return;
  }
  bw.put(final, 1);
  bw.put(2, 2);
  bw.put(uint32_t(hlit - 257), 5);
  bw.put(uint32_t(hdist - 1), 5);
  bw.put(uint32_t(hclen - 4), 4);
  for (size_t i = 0; i < hclen; ++i) {
    bw.put(clen[clen_order[i]], 3);
  }
  auto ccode = reversed_codes(clen);
  for (const Rle &r : rle) {
    bw.put(ccode[r.sym], clen[r.sym]);
    if (rle_extra[r.sym]) {
      bw.put(r.extra, rle_extra[r.sym]);
    }
  }
  emit(llen, reversed_codes(llen), dlen, reversed_codes(dlen));
}

/// LZ77 match finder over a sliding window with hash chains.
class Matcher {
public:
  explicit Matcher(std::span<const uint8_t> in)
      : in_(in), bits_(std::clamp(std::bit_width(in.size()) - 1, 8, 15)),
        head_(size_t(1) << bits_, npos),
        prev_(std::bit_ceil(std::min(in.size(), window)), npos),
        mask_(prev_.size() - 1) {}

  struct Match {
    size_t len = 0, dist = 0;
  };

  /// Longest match for position `p` (len 0 if shorter than min_match).
  Match find(size_t p) {
    const size_t n = in_.size();
    if (p + min_match > n) {
      return {};
    }
    insert_until(p);
    const size_t limit = std::min(max_match, n - p);
    const uint8_t *cur = in_.data() + p;
    size_t best = min_match - 1, best_dist = 0;
    size_t c = head_[hash(p)];
    for (size_t chain = max_chain; c != npos && chain > 0; --chain) {
      size_t dist = p - c;
      if (dist > window) {
        break;
      }
      const uint8_t *cand = in_.data() + c;
      if (cand[best] == cur[best]) {
        size_t l = 0;
        while (l < limit && cand[l] == cur[l]) {
          ++l;
        }
        if (l > best) {
          best = l;
          best_dist = dist;
          if (l == limit) {
            break;
          }
        }
      }
      size_t next = prev_[c & mask_];
      if (next == npos || next >= c) {
        break;
      }
      c = next;
    }
    if (best < min_match) {
      return {};
    }
    return {best, best_dist};
  }

private:
  static constexpr size_t npos = SIZE_MAX;

  size_t hash(size_t p) const {
    const uint8_t *s = in_.data() + p;
    uint32_t v = uint32_t(s[0]) << 16 | uint32_t(s[1]) << 8 | s[2];
    return (v * 2654435761u) >> (32 - bits_);
  }

  void insert_until(size_t p) {
    for (; inserted_ < p; ++inserted_) {
      if (inserted_ + min_match <= in_.size()) {
        size_t h = hash(inserted_);
        prev_[inserted_ & mask_] = head_[h];
        head_[h] = inserted_;
      }
    }
  }

  std::span<const uint8_t> in_;
  int bits_;
  std::vector<size_t> head_, prev_;
  size_t mask_;
  size_t inserted_ = 0;
};

// ---- decoder --------------------------------------------------------------

/// Canonical Huffman decoding table.
struct Huffman {
  std::array<uint16_t, max_bits + 1> count{};
  std::vector<uint16_t> symbol;

  /// Returns 0 for a complete code (or no codes), > 0 for an incomplete one
  /// and < 0 for an oversubscribed one.
  int build(const uint8_t *len, size_t n) {
    count.fill(0);
    for (size_t s = 0; s < n; ++s) {
      ++count[len[s]];
    }
    if (count[0] == n) {
      return 0;
    }
    int left = 1;
    for (int l = 1; l <= max_bits; ++l) {
      left = (left << 1) - count[size_t(l)];
      if (left < 0) {
        return left;
      }
    }
    std::array<uint16_t, max_bits + 1> offs{};
    for (int l = 1; l < max_bits; ++l) {
      offs[size_t(l + 1)] = uint16_t(offs[size_t(l)] + count[size_t(l)]);
    }
    symbol.assign(n, 0);
    for (size_t s = 0; s < n; ++s) {
      if (len[s] != 0) {
        symbol[offs[len[s]]++] = static_cast<uint16_t>(s);
      }
    }
    return left;
  }

  /// Valid for literal/length and distance codes: complete, or a single code
  /// of one bit (RFC 1951 allows that for one distance code), or empty.
  bool build_lenient(const uint8_t *len, size_t n) {
    int left = build(len, n);
    return left == 0 || (left > 0 && n - count[0] == count[1]);
  }

  /// Next symbol from `br`, or -1 for an invalid code or end of input.
  int decode(BitReader &br) const {
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= max_bits; ++l) {
      code |= int(br.bits(1));
      if (br.bad) {
        return -1;
      }
      int n = count[size_t(l)];
      if (code - n < first) {
        return symbol[size_t(index + code - first)];
      }
      index += n;
      first = (first + n) << 1;
      code <<= 1;
    }
    return -1;
  }
};

struct FixedTables {
  Huffman lit, dist;
};

inline const FixedTables &fixed_tables() {
  static const FixedTables t = [] {
    FixedTables f;
    const FixedCodes &c = fixed_codes();
    f.lit.build(c.lit_len.data(), c.lit_len.size());
    f.dist.build(c.dist_len.data(), c.dist_len.size());
    return f;
  }();
  return t;
}

/// Decodes the symbols of one Huffman block into `out`.
inline bool inflate_codes(BitReader &br, const Huffman &lit,
                          const Huffman &dist, std::vector<uint8_t> &out,
                          size_t max_size) {
  for (;;) {
    int sym = lit.decode(br);
    if (sym < 0) {
      return false;
    }
    if (sym < 256) {
      if (out.size() >= max_size) {
        return false;
      }
      out.push_back(static_cast<uint8_t>(sym));
      continue;
    }
    if (sym == 256) {
      return true;
    }
    sym -= 257;
    if (sym >= 29) {
      return false;
    }
    size_t len = len_base[sym] + br.bits(len_extra[sym]);
    int ds = dist.decode(br);
    if (ds < 0 || ds >= 30) {
      return false;
    }
    size_t d = dist_base[ds] + br.bits(dist_extra[ds]);
    if (br.bad || d > out.size() || len > max_size - out.size()) {
      return false;
    }
    size_t at = out.size();
    out.resize(at + len);
    uint8_t *dst = out.data() + at;
    const uint8_t *from = dst - d;
    for (size_t k = 0; k < len; ++k) { // may overlap: byte by byte
      dst[k] = from[k];
    }
  }
}

inline bool inflate_dynamic(BitReader &br, std::vector<uint8_t> &out,
                            size_t max_size) {
  size_t nlen = br.bits(5) + 257;
  size_t ndist = br.bits(5) + 1;
  size_t ncode = br.bits(4) + 4;
  if (br.bad || nlen > 286 || ndist > 30) {
    return false;
  }
  std::array<uint8_t, 286 + 30> lengths{};
  for (size_t i = 0; i < ncode; ++i) {
    lengths[clen_order[i]] = static_cast<uint8_t>(br.bits(3));
  }
  Huffman clen;
  if (br.bad || clen.build(lengths.data(), 19) != 0) {
    return false; // code length code must be complete
  }
  size_t total = nlen + ndist;
  size_t idx = 0;
  while (idx < total) {
    int sym = clen.decode(br);
    if (sym < 0) {
      return false;
    }
    if (sym < 16) {
      lengths[idx++] = static_cast<uint8_t>(sym);
      continue;
    }
    uint8_t value = 0;
    size_t repeat = 0;
    if (sym == 16) {
      if (idx == 0) {
        return false;
      }
      value = lengths[idx - 1];
      repeat = 3 + br.bits(2);
    } else if (sym == 17) {
      repeat = 3 + br.bits(3);
    } else {
      repeat = 11 + br.bits(7);
    }
    if (br.bad || repeat > total - idx) {
      return false;
    }
    std::fill_n(lengths.begin() + long(idx), repeat, value);
    idx += repeat;
  }
  if (lengths[256] == 0) {
    return false; // no end-of-block code
  }
  Huffman lit, dist;
  if (!lit.build_lenient(lengths.data(), nlen) ||
      !dist.build_lenient(lengths.data() + nlen, ndist)) {
    return false;
  }
  return inflate_codes(br, lit, dist, out, max_size);
}

inline bool inflate_stored(BitReader &br, std::vector<uint8_t> &out,
                           size_t max_size) {
  br.align();
  std::span<const uint8_t> in = br.in;
  if (in.size() - br.pos < 4) {
    return false;
  }
  size_t len = size_t(in[br.pos]) | size_t(in[br.pos + 1]) << 8;
  size_t nlen = size_t(in[br.pos + 2]) | size_t(in[br.pos + 3]) << 8;
  br.pos += 4;
  if (len != (~nlen & 0xffff) || in.size() - br.pos < len ||
      len > max_size - out.size()) {
    return false;
  }
  out.insert(out.end(), in.begin() + long(br.pos),
             in.begin() + long(br.pos + len));
  br.pos += len;
  return true;
}

} // namespace detail

/// Compresses `in` into a raw DEFLATE stream.
inline std::vector<uint8_t> compress(std::span<const uint8_t> in) {
  using namespace detail;
  std::vector<uint8_t> out;
  out.reserve(in.size() / 2 + 16);
  BitWriter bw{out};
  const size_t n = in.size();
  if (n == 0) {
    bw.put(1, 1); // final fixed block holding only end-of-block
    bw.put(1, 2);
    bw.put(0, 7);
    bw.align();
    return out;
  }

  Matcher m(in);
  std::vector<Token> tokens;
  tokens.reserve(block_symbols);
  size_t block_start = 0;
  size_t i = 0;
  Matcher::Match cur = m.find(0);
  while (i < n) {
    bool literal = cur.len == 0;
    if (!literal && cur.len < lazy_limit && i + 1 < n) {
      // A longer match one byte later is worth a literal now.
      Matcher::Match next = m.find(i + 1);
      if (next.len > cur.len) {
        literal = true;
        tokens.push_back({in[i], 0});
        ++i;
        cur = next;
      }
    }
    if (!literal) {
      tokens.push_back({uint16_t(cur.len), uint16_t(cur.dist)});
      i += cur.len;
      cur = i < n ? m.find(i) : Matcher::Match{};
    } else if (cur.len == 0) {
      tokens.push_back({in[i], 0});
      ++i;
      cur = i < n ? m.find(i) : Matcher::Match{};
    }
    if (tokens.size() >= block_symbols || i == n) {
      write_block(bw, tokens, in.subspan(block_start, i - block_start),
                  i == n);
      tokens.clear();
      block_start = i;
    }
  }
  bw.align();
  return out;
}

/// Decompresses a raw DEFLATE stream. Returns nullopt on malformed input or if
/// the output would exceed `max_size` bytes.
inline std::optional<std::vector<uint8_t>>
decompress(std::span<const uint8_t> in, size_t max_size) {
  using namespace detail;
  std::vector<uint8_t> out;
  BitReader br{in};
  bool last = false;
  do {
    last = br.bits(1) != 0;
    uint32_t type = br.bits(2);
    if (br.bad) {
      return std::nullopt;
    }
    bool ok = false;
    switch (type) {
    case 0: ok = inflate_stored(br, out, max_size); break;
    case 1: {
      const FixedTables &f = fixed_tables();
      ok = inflate_codes(br, f.lit, f.dist, out, max_size);
      break;
    }
    case 2: ok = inflate_dynamic(br, out, max_size); break;
    default: ok = false; break;
    }
    if (!ok) {
      return std::nullopt;
    }
  } while (!last);
  if (br.pos != in.size()) {
    return std::nullopt; // trailing bytes after the final block
  }
  return out;
}

} // namespace ionet::deflate
