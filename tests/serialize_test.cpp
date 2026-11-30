#include "ionet/serialize.hpp"
#include "test.hpp"

#include <limits>

using namespace ionet;

struct Point {
  float x = 0;
  float y = 0;
  SERIALIZABLE(x, y)
  bool operator==(const Point &) const = default;
};

struct Polyline {
  std::string name;
  std::vector<Point> points;
  SERIALIZABLE(name, points)
  bool operator==(const Polyline &) const = default;
};

struct Dataset {
  std::string label;
  std::vector<std::string> tags;
  std::vector<Polyline> lines;
  std::vector<int32_t> scores;
  std::map<std::string, std::vector<int32_t>> groups;
  SERIALIZABLE(label, tags, lines, scores, groups)
  bool operator==(const Dataset &) const = default;
};

// Has padding between `a` and `b`; must serialize as 5 bytes everywhere.
struct Padded {
  uint8_t a = 0;
  uint32_t b = 0;
  SERIALIZABLE(a, b)
  bool operator==(const Padded &) const = default;
};

enum class Color : uint16_t { Red = 1, Green = 2, Blue = 0x1234 };

template <typename T> static bool roundtrip(const T &value) {
  Bytes buf = serialize(value);
  T out{};
  try {
    deserialize(ByteView(buf), out);
  } catch (const SerializationError &) {
    return false;
  }
  return out == value;
}

template <typename T> static bool rejects(const Bytes &buf) {
  T out{};
  try {
    deserialize(ByteView(buf), out);
  } catch (const SerializationError &) {
    return true;
  }
  return false;
}

TEST(Arithmetic) {
  CHECK(roundtrip(true));
  CHECK(roundtrip(false));
  CHECK(roundtrip(uint8_t{255}));
  CHECK(roundtrip(int8_t{-128}));
  CHECK(roundtrip(uint16_t{65535}));
  CHECK(roundtrip(int16_t{-1000}));
  CHECK(roundtrip(uint32_t{0xdeadbeef}));
  CHECK(roundtrip(int32_t{-123456}));
  CHECK(roundtrip(std::numeric_limits<uint64_t>::max()));
  CHECK(roundtrip(std::numeric_limits<int64_t>::min()));
  CHECK(roundtrip(-3.14f));
  CHECK(roundtrip(2.718281828459045));
  CHECK(roundtrip('x'));
}

TEST(WireFormatIsLittleEndian) {
  CHECK(serialize(uint32_t{0x01020304}) == (Bytes{4, 3, 2, 1}));
  CHECK(serialize(int16_t{-2}) == (Bytes{0xfe, 0xff}));
  CHECK(serialize(1.0f) == (Bytes{0, 0, 0x80, 0x3f}));
  CHECK(serialize(std::string("hi")) == (Bytes{2, 0, 0, 0, 'h', 'i'}));
  CHECK(serialize(true) == Bytes{1});
}

TEST(Enums) {
  CHECK(roundtrip(Color::Blue));
  CHECK(serialize(Color::Blue) == (Bytes{0x34, 0x12}));
}

TEST(Strings) {
  CHECK(roundtrip(std::string{}));
  CHECK(roundtrip(std::string{"hello world"}));
  CHECK(roundtrip(std::string("\x00\x01\x02", 3)));
}

TEST(Containers) {
  CHECK(roundtrip(std::vector<int32_t>{}));
  CHECK(roundtrip(std::vector<uint8_t>{1, 2, 3, 255, 0}));
  CHECK(roundtrip(std::vector<double>{1.5, -2.25}));
  CHECK(roundtrip(std::vector<bool>{true, false, true, true}));
  CHECK(roundtrip(std::vector<bool>{}));
  CHECK(roundtrip(std::array<int32_t, 4>{10, -20, 30, -40}));
  CHECK(roundtrip(std::set<std::string>{"apple", "banana"}));
  CHECK(roundtrip(std::map<int32_t, std::string>{{1, "a"}, {-1, "neg"}}));
  CHECK(roundtrip(std::optional<std::string>{}));
  CHECK(roundtrip(std::optional<std::string>{"set"}));
  CHECK(roundtrip(std::pair<int32_t, std::string>{42, "hello"}));
  CHECK(roundtrip(std::tuple<int32_t, float, std::string>{7, 2.5f, "w"}));
  CHECK(roundtrip(std::variant<int32_t, std::string>{int32_t{42}}));
  CHECK(roundtrip(std::variant<int32_t, std::string>{std::string{"v"}}));
}

TEST(Structs) {
  CHECK(roundtrip(Point{3.14f, 2.71f}));
  CHECK(roundtrip(Polyline{"zigzag", {{0, 0}, {1, 2}, {3, -1}}}));
  CHECK(roundtrip(Polyline{"empty", {}}));
  Dataset d{"experiment",
            {"alpha", "beta"},
            {{"A", {{1, 2}, {3, 4}}}, {"B", {}}},
            {100, -200, 0},
            {{"odd", {1, 3}}, {"none", {}}}};
  CHECK(roundtrip(d));
  Polyline big{"stress", {}};
  for (int i = 0; i < 10000; ++i) {
    big.points.push_back({float(i), float(-i)});
  }
  CHECK(roundtrip(big));
}

TEST(StructsInVectorsUseFieldEncoding) {
  // v1 copied trivially copyable structs as raw memory, leaking padding.
  CHECK(serialize(Padded{1, 2}).size() == 5);
  std::vector<Padded> v(3, Padded{1, 2});
  CHECK(serialize(v).size() == 4 + 3 * 5);
  CHECK(roundtrip(v));
}

TEST(RejectsTruncatedInput) {
  Bytes b = serialize(uint64_t{0xdeadbeef});
  b.resize(4);
  CHECK(rejects<uint64_t>(b));
  Bytes s = serialize(std::string("hello"));
  s.pop_back();
  CHECK(rejects<std::string>(s));
  CHECK(rejects<Polyline>(Bytes{}));
}

TEST(RejectsTrailingBytes) {
  Bytes b = serialize(uint32_t{1});
  b.push_back(0);
  CHECK(rejects<uint32_t>(b));
}

TEST(RejectsInvalidValues) {
  CHECK(rejects<bool>(Bytes{2}));
  Bytes v = serialize(uint32_t{99}); // variant index out of range
  write_data(v, int32_t{0});
  CHECK(rejects<std::variant<int32_t, std::string>>(v));
  CHECK(rejects<std::optional<int32_t>>(Bytes{7}));
}

TEST(RejectsHugeCountsWithoutAllocating) {
  // A 4-byte count of ~4 billion followed by nothing must fail fast instead of
  // trying to allocate gigabytes.
  Bytes huge = {0xff, 0xff, 0xff, 0xff};
  CHECK(rejects<std::string>(huge));
  CHECK(rejects<std::vector<uint64_t>>(huge));
  CHECK(rejects<std::vector<Polyline>>(huge));
  CHECK(rejects<std::vector<bool>>(huge));
  CHECK(rejects<std::set<int32_t>>(huge));
  CHECK((rejects<std::map<int32_t, int32_t>>(huge)));
}

TEST(EmptyBuffersAreSafe) {
  // v1 called memcpy(nullptr, nullptr, 0) here (UBSan error).
  CHECK(roundtrip(std::vector<uint8_t>{}));
  std::vector<uint8_t> out{1, 2};
  Bytes buf = {0, 0, 0, 0};
  ByteView view(buf);
  read_data(view, out);
  CHECK(out.empty());
}

TEST_MAIN()
