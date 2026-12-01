#include "ionet/compress/deflate.hpp"
#include "test.hpp"

#include <random>
#include <string>

using namespace ionet;
using test::hex;
using test::str;

static bool roundtrip(const std::vector<uint8_t> &in) {
  auto packed = deflate::compress(in);
  auto out = deflate::decompress(packed, in.size());
  return out && *out == in;
}

static int first_block_type(const std::vector<uint8_t> &packed) {
  return (packed[0] >> 1) & 3;
}

static const std::string lorem =
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod "
    "tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim "
    "veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea "
    "commodo consequat. Duis aute irure dolor in reprehenderit in voluptate "
    "velit esse cillum dolore eu fugiat nulla pariatur.";

TEST(RoundTripsEdgeCases) {
  CHECK(roundtrip({}));
  CHECK(deflate::compress({}) == hex("0300")); // same bytes as zlib
  CHECK(roundtrip({42}));
  for (size_t n = 0; n < 40; ++n) {
    CHECK(roundtrip(std::vector<uint8_t>(n, 'a')));
  }
  CHECK(roundtrip(std::vector<uint8_t>(1000000, 0))); // many blocks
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
    size_t n = rng() % 40000;
    int alphabet = 1 + int(rng() % 256);
    std::vector<uint8_t> v;
    while (v.size() < n) {
      if (!v.empty() && rng() % 3 == 0) {
        size_t from = rng() % v.size();
        size_t len = 1 + rng() % 400;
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

TEST(PicksBlockType) {
  auto text = deflate::compress(str(lorem + lorem));
  CHECK(first_block_type(text) == 2); // dynamic Huffman
  CHECK(text.size() < lorem.size());

  auto small = deflate::compress(str("hello hello hello"));
  CHECK(first_block_type(small) == 1); // fixed Huffman

  std::mt19937 rng(7);
  std::vector<uint8_t> noise(100000);
  for (auto &b : noise) {
    b = uint8_t(rng());
  }
  auto stored = deflate::compress(noise);
  CHECK(first_block_type(stored) == 0); // stored: 5 bytes per block
  CHECK(stored.size() <= noise.size() + 5 * (noise.size() / 16384 + 1));
  CHECK(roundtrip(noise));
}

TEST(DecodesZlibOutput) {
  // Raw DEFLATE streams written by zlib 1.3.1 (windowBits = -15).
  auto dynamic = hex(
      "3590c16d053108445b9902beb68a1c734d01c4269b918ced6fc357ca0f9b556e80e1cd8c"
      "dfc75203e70e431d6d2c6c3ac4d41f28a36f2dae1e0b5239b90bfb096dccc7ad350fa08c"
      "6da3c2d5661eb31756d6e88e7034f94c3cd46fb4c2e4ec02697c861cf87068a7251bc6ab"
      "78652bf6c033b8d1c7f61515faa3abd0c5393aa235b1326ef2b5c4cd4be90fc999cb5049"
      "e3969ec61d20a5fcc0db8594700557a4933b2b3b96cea5dfdaabae0c9e83d76831534ed3"
      "4e2685eead286cedff873250e02b4e8aa35f8630656513ebf805");
  CHECK(first_block_type(dynamic) == 2);
  auto out = deflate::decompress(dynamic, 1000);
  CHECK(out && *out == str(lorem));

  auto fixed = hex("cb48cdc9c957c8c020cbf38b725200");
  out = deflate::decompress(fixed, 1000);
  CHECK(out && *out == str("hello hello hello hello world"));

  auto stored = hex("010c00f3ff73746f72656420626c6f636b");
  out = deflate::decompress(stored, 1000);
  CHECK(out && *out == str("stored block"));
}

TEST(CompressesText) {
  std::string text;
  for (int i = 0; i < 50; ++i) {
    text += "the quick brown fox jumps over the lazy dog. ";
  }
  auto packed = deflate::compress(str(text));
  CHECK(packed.size() < text.size() / 20);
}

TEST(RejectsOutputAboveLimit) {
  std::vector<uint8_t> zeros(100000, 0);
  auto packed = deflate::compress(zeros);
  CHECK(packed.size() < 1000);
  CHECK(!deflate::decompress(packed, 99999).has_value());
  CHECK(deflate::decompress(packed, 100000).has_value());

  auto stored = hex("010c00f3ff73746f72656420626c6f636b");
  CHECK(!deflate::decompress(stored, 11).has_value());
}

TEST(RejectsMalformedInput) {
  CHECK(!deflate::decompress({}, 100).has_value());
  CHECK(!deflate::decompress(hex("07"), 100).has_value()); // block type 3

  auto stored = hex("010c00f3ff73746f72656420626c6f636b");
  auto bad_nlen = stored;
  bad_nlen[3] ^= 1;
  CHECK(!deflate::decompress(bad_nlen, 100).has_value());
  auto short_stored = stored;
  short_stored.pop_back();
  CHECK(!deflate::decompress(short_stored, 100).has_value());

  // Not final: the stream ends without a final block.
  auto not_final = stored;
  not_final[0] = 0;
  CHECK(!deflate::decompress(not_final, 100).has_value());

  // Fixed block whose first symbol is a match: distance before the output.
  // BFINAL=1, BTYPE=01, length code 257 (0000001), distance code 0 (00000).
  CHECK(!deflate::decompress(hex("0302"), 100).has_value());

  auto good = deflate::compress(str(lorem + lorem));
  CHECK(deflate::decompress(good, 1000).has_value());
  auto trailing = good;
  trailing.push_back(0);
  CHECK(!deflate::decompress(trailing, 1000).has_value());
  auto truncated = good;
  truncated.pop_back();
  CHECK(!deflate::decompress(truncated, 1000).has_value());
}

TEST(RejectsInvalidCodes) {
  using deflate::detail::Huffman;
  Huffman h;
  uint8_t over[3] = {1, 1, 1}; // three 1-bit codes
  CHECK(h.build(over, 3) < 0);
  uint8_t incomplete[3] = {1, 2, 0};
  CHECK(h.build(incomplete, 3) > 0);
  CHECK(!h.build_lenient(incomplete, 3));
  uint8_t single[3] = {0, 1, 0}; // one distance code of one bit is allowed
  CHECK(h.build_lenient(single, 3));
  uint8_t none[3] = {0, 0, 0};
  CHECK(h.build_lenient(none, 3));
}

TEST(FuzzNeverCrashes) {
  std::mt19937 rng(99);
  std::vector<std::vector<uint8_t>> seeds = {
      deflate::compress(str(lorem)),
      deflate::compress(str("hello hello hello hello world world")),
      hex("010c00f3ff73746f72656420626c6f636b")};
  for (int iter = 0; iter < 30000; ++iter) {
    std::vector<uint8_t> v = seeds[size_t(iter) % seeds.size()];
    int flips = 1 + int(rng() % 4);
    for (int f = 0; f < flips; ++f) {
      v[rng() % v.size()] ^= uint8_t(1u << (rng() % 8));
    }
    if (rng() % 4 == 0) {
      v.resize(rng() % (v.size() + 1));
    }
    auto out = deflate::decompress(v, 1000);
    if (out && out->size() > 1000) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

TEST_MAIN()
