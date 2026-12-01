#include "ionet/compress/lz4.hpp"
#include "test.hpp"

#include <random>
#include <string>

using namespace ionet;
using test::hex;
using test::str;

static bool roundtrip(const std::vector<uint8_t> &in) {
  auto packed = lz4::compress(in);
  auto out = lz4::decompress(packed, in.size());
  return out && *out == in;
}

/// Wraps a raw LZ4 block in ionet's header.
static std::vector<uint8_t> framed(uint32_t size,
                                   const std::vector<uint8_t> &block) {
  std::vector<uint8_t> v = {lz4::mode_lz4, uint8_t(size), uint8_t(size >> 8),
                            uint8_t(size >> 16), uint8_t(size >> 24)};
  v.insert(v.end(), block.begin(), block.end());
  return v;
}

TEST(RoundTripsEdgeCases) {
  CHECK(roundtrip({}));
  CHECK(roundtrip({42}));
  for (size_t n = 0; n < 40; ++n) { // around the end-of-block rules
    CHECK(roundtrip(std::vector<uint8_t>(n, 'a')));
  }
  CHECK(roundtrip(std::vector<uint8_t>(100000, 0))); // long length chains
  std::vector<uint8_t> all;
  for (int r = 0; r < 4; ++r) {
    for (int i = 0; i < 256; ++i) {
      all.push_back(uint8_t(i));
    }
  }
  CHECK(roundtrip(all));
}

TEST(RoundTripsRandomData) {
  std::mt19937 rng(12345);
  for (int iter = 0; iter < 300; ++iter) {
    // Small alphabets and copied chunks give many short and overlapping
    // matches; large ones give literal runs.
    size_t n = rng() % 20000;
    int alphabet = 1 + int(rng() % 256);
    std::vector<uint8_t> v;
    while (v.size() < n) {
      if (!v.empty() && rng() % 3 == 0) {
        size_t from = rng() % v.size();
        size_t len = 1 + rng() % 300;
        for (size_t k = 0; k < len; ++k) {
          v.push_back(v[from + k]);
        }
      } else {
        v.push_back(uint8_t(rng() % alphabet));
      }
    }
    if (!roundtrip(v)) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

TEST(MatchesFarApart) {
  // A repeat 60000 bytes back is in range, 70000 is past the u16 offset.
  std::mt19937 rng(3);
  std::vector<uint8_t> chunk(1000);
  for (auto &b : chunk) {
    b = uint8_t(rng());
  }
  for (size_t gap : {60000u, 70000u}) {
    std::vector<uint8_t> v = chunk;
    for (size_t i = 0; i < gap - chunk.size(); ++i) {
      v.push_back(uint8_t(rng()));
    }
    v.insert(v.end(), chunk.begin(), chunk.end());
    CHECK(roundtrip(v));
  }
}

TEST(CompressesText) {
  std::string text;
  for (int i = 0; i < 50; ++i) {
    text += "the quick brown fox jumps over the lazy dog. ";
  }
  auto packed = lz4::compress(str(text));
  CHECK(packed[0] == lz4::mode_lz4);
  CHECK(packed.size() < text.size() / 10);
}

TEST(FallsBackToStoredForIncompressible) {
  std::mt19937 rng(7);
  std::vector<uint8_t> noise(4096);
  for (auto &b : noise) {
    b = uint8_t(rng());
  }
  auto packed = lz4::compress(noise);
  CHECK(packed[0] == lz4::mode_stored);
  CHECK(packed.size() == noise.size() + 1);
  auto tiny = lz4::compress(str("hi"));
  CHECK(tiny[0] == lz4::mode_stored);
}

TEST(DecodesReferenceEncoder) {
  // 20 x "the quick brown fox jumps over the lazy dog. " + "THE END",
  // compressed by the reference LZ4 library (high compression mode).
  std::string text;
  for (int i = 0; i < 20; ++i) {
    text += "the quick brown fox jumps over the lazy dog. ";
  }
  text += "THE END";
  auto block = hex("f01074686520717569636b2062726f776e20666f78206a756d7073206f"
                   "766572201f00af6c617a7920646f672e202d00ffffff477054484520"
                   "454e44");
  auto out = lz4::decompress(framed(uint32_t(text.size()), block), 1000);
  CHECK(out && *out == str(text));
}

TEST(DecodesHandWrittenSequences) {
  // "abc" then a match of 9 at offset 3 (overlapping), then literals "xyz".
  auto block = hex("35 616263 0300 30 78797a");
  auto out = lz4::decompress(framed(15, block), 100);
  CHECK(out && *out == str("abcabcabcabcxyz"));
}

TEST(RejectsOutputAboveLimit) {
  std::vector<uint8_t> zeros(100000, 0);
  auto packed = lz4::compress(zeros);
  CHECK(packed.size() < 1000);
  CHECK(!lz4::decompress(packed, 99999).has_value());
  CHECK(lz4::decompress(packed, 100000).has_value());

  auto stored = lz4::compress(str("hi"));
  CHECK(!lz4::decompress(stored, 1).has_value());
}

TEST(RejectsDecompressionBomb) {
  // Header claims 4 GiB from a handful of bytes.
  CHECK(!lz4::decompress(framed(0xffffffff, hex("10 61")), 16u << 20)
             .has_value());
  // Header within limits but far more than the block can produce.
  CHECK(!lz4::decompress(framed(1000000, hex("10 61")), 16u << 20)
             .has_value());
}

TEST(RejectsMalformedInput) {
  CHECK(!lz4::decompress({}, 100).has_value());
  CHECK(!lz4::decompress(std::vector<uint8_t>{7, 1, 2}, 100).has_value());
  CHECK(!lz4::decompress(framed(0, hex("00")), 100).has_value());

  CHECK(lz4::decompress(framed(15, hex("35 616263 0300 30 78797a")), 100));
  // Offset 0.
  CHECK(!lz4::decompress(framed(15, hex("35 616263 0000 30 78797a")), 100));
  // Offset before the start of the output.
  CHECK(!lz4::decompress(framed(15, hex("35 616263 0400 30 78797a")), 100));
  // Size in the header does not match the data.
  CHECK(!lz4::decompress(framed(16, hex("35 616263 0300 30 78797a")), 100));
  CHECK(!lz4::decompress(framed(14, hex("35 616263 0300 30 78797a")), 100));
  // Stream ends right after a match (no final literal sequence).
  CHECK(!lz4::decompress(framed(12, hex("35 616263 0300")), 100));
  // Truncated literals, offset and length bytes.
  CHECK(!lz4::decompress(framed(15, hex("35 6162")), 100));
  CHECK(!lz4::decompress(framed(15, hex("35 616263 03")), 100));
  CHECK(!lz4::decompress(framed(300, hex("f0 ff")), 1000));

  auto good = lz4::compress(str("abracadabra abracadabra abracadabra"));
  CHECK(good[0] == lz4::mode_lz4);
  auto trailing = good;
  trailing.push_back(0);
  CHECK(!lz4::decompress(trailing, 1000).has_value());
  auto truncated = good;
  truncated.pop_back();
  CHECK(!lz4::decompress(truncated, 1000).has_value());
}

TEST(FuzzNeverCrashes) {
  std::mt19937 rng(99);
  auto seed = lz4::compress(str("hello hello hello hello world world world"));
  for (int iter = 0; iter < 20000; ++iter) {
    std::vector<uint8_t> v = seed;
    int flips = 1 + int(rng() % 4);
    for (int f = 0; f < flips; ++f) {
      v[rng() % v.size()] ^= uint8_t(1u << (rng() % 8));
    }
    if (rng() % 4 == 0) {
      v.resize(rng() % (v.size() + 1));
    }
    auto out = lz4::decompress(v, 1000);
    if (out && out->size() > 1000) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

TEST_MAIN()
