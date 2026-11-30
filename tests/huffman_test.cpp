#include "ionet/compress/huffman.hpp"
#include "test.hpp"

#include <random>
#include <string>

using namespace ionet;
using test::str;

static bool roundtrip(const std::vector<uint8_t> &in) {
  auto packed = huffman::compress(in);
  auto out = huffman::decompress(packed, in.size());
  return out && *out == in;
}

TEST(RoundTripsEdgeCases) {
  CHECK(roundtrip({}));
  CHECK(roundtrip({42}));
  CHECK(roundtrip(std::vector<uint8_t>(1000, 'a'))); // single symbol
  CHECK(roundtrip({0, 1}));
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
  for (int iter = 0; iter < 200; ++iter) {
    size_t n = rng() % 5000;
    int alphabet = 1 + int(rng() % 256);
    std::vector<uint8_t> v(n);
    for (auto &b : v) {
      b = uint8_t(rng() % alphabet);
    }
    if (!roundtrip(v)) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

TEST(SkewedDistributionNeedsLengthLimit) {
  // Fibonacci-like frequencies force a deep tree (> 15 levels) before limiting.
  std::vector<uint8_t> v;
  uint64_t a = 1, b = 1;
  for (int s = 0; s < 25; ++s) {
    for (uint64_t i = 0; i < a; ++i) {
      v.push_back(uint8_t(s));
    }
    uint64_t c = a + b;
    a = b;
    b = c;
  }
  CHECK(v.size() > 100000);
  CHECK(roundtrip(v));
}

TEST(CompressesText) {
  std::string text;
  for (int i = 0; i < 50; ++i) {
    text += "the quick brown fox jumps over the lazy dog. ";
  }
  auto packed = huffman::compress(str(text));
  CHECK(packed[0] == huffman::mode_huffman);
  CHECK(packed.size() < text.size() * 7 / 10);
}

TEST(FallsBackToStoredForIncompressible) {
  std::mt19937 rng(7);
  std::vector<uint8_t> noise(4096);
  for (auto &b : noise) {
    b = uint8_t(rng());
  }
  auto packed = huffman::compress(noise);
  CHECK(packed[0] == huffman::mode_stored);
  CHECK(packed.size() == noise.size() + 1);
  auto tiny = huffman::compress(str("hi"));
  CHECK(tiny[0] == huffman::mode_stored);
}

TEST(RejectsOutputAboveLimit) {
  std::vector<uint8_t> zeros(100000, 0);
  auto packed = huffman::compress(zeros);
  CHECK(packed.size() < 20000); // ~1 bit per byte
  CHECK(!huffman::decompress(packed, 99999).has_value());
  CHECK(huffman::decompress(packed, 100000).has_value());

  auto stored = huffman::compress(str("hi"));
  CHECK(!huffman::decompress(stored, 1).has_value());
}

TEST(RejectsDecompressionBomb) {
  // Header claims 4 GiB from a handful of bytes.
  std::vector<uint8_t> bomb = {huffman::mode_huffman, 0xff, 0xff, 0xff, 0xff,
                               1, 0, 0, 1, 0x00};
  CHECK(!huffman::decompress(bomb, 16u << 20).has_value());
}

TEST(RejectsMalformedInput) {
  CHECK(!huffman::decompress({}, 100).has_value());
  CHECK(!huffman::decompress(std::vector<uint8_t>{7, 1, 2}, 100).has_value());

  auto good = huffman::compress(str("abracadabra abracadabra abracadabra"));
  CHECK(good[0] == huffman::mode_huffman);
  CHECK(huffman::decompress(good, 1000).has_value());

  auto trailing = good;
  trailing.push_back(0);
  CHECK(!huffman::decompress(trailing, 1000).has_value());

  auto truncated = good;
  truncated.pop_back();
  CHECK(!huffman::decompress(truncated, 1000).has_value());

  // Oversubscribed code: three symbols with 1-bit codes.
  std::vector<uint8_t> over = {huffman::mode_huffman, 4, 0, 0, 0, 1, 2,
                               'a', 1, 'b', 1, 'c', 1, 0x00};
  CHECK(!huffman::decompress(over, 100).has_value());

  // Duplicate symbol in sparse table.
  std::vector<uint8_t> dup = {huffman::mode_huffman, 2, 0, 0, 0, 1, 1,
                              'a', 1, 'a', 1, 0x40};
  CHECK(!huffman::decompress(dup, 100).has_value());
}

TEST(FuzzNeverCrashes) {
  std::mt19937 rng(99);
  auto seed = huffman::compress(str("hello hello hello hello world world"));
  for (int iter = 0; iter < 20000; ++iter) {
    std::vector<uint8_t> v = seed;
    int flips = 1 + int(rng() % 4);
    for (int f = 0; f < flips; ++f) {
      v[rng() % v.size()] ^= uint8_t(1u << (rng() % 8));
    }
    if (rng() % 4 == 0) {
      v.resize(rng() % (v.size() + 1));
    }
    auto out = huffman::decompress(v, 1000);
    if (out && out->size() > 1000) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

TEST_MAIN()
