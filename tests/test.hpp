#pragma once

// Minimal test harness: CHECK(expr) records a result, TEST_MAIN runs tests.

#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace test {

inline int &passed() {
  static int n = 0;
  return n;
}
inline int &failed() {
  static int n = 0;
  return n;
}

inline void check(bool ok, const char *expr, const char *file, int line) {
  if (ok) {
    ++passed();
  } else {
    ++failed();
    std::printf("  [FAIL] %s:%d: %s\n", file, line, expr);
  }
}

struct Case {
  const char *name;
  void (*fn)();
};

inline std::vector<Case> &cases() {
  static std::vector<Case> c;
  return c;
}

struct Register {
  Register(const char *name, void (*fn)()) { cases().push_back({name, fn}); }
};

inline int run() {
  for (const auto &c : cases()) {
    int before = failed();
    c.fn();
    std::printf("%s %s\n", failed() == before ? "[PASS]" : "[FAIL]", c.name);
  }
  std::printf("\nResults: %d checks passed, %d failed\n", passed(), failed());
  return failed() == 0 ? 0 : 1;
}

inline std::vector<uint8_t> hex(const std::string &s) {
  std::vector<uint8_t> out;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  int hi = -1;
  for (char c : s) {
    int v = nib(c);
    if (v < 0) continue;
    if (hi < 0) {
      hi = v;
    } else {
      out.push_back(static_cast<uint8_t>(hi << 4 | v));
      hi = -1;
    }
  }
  return out;
}

template <typename A> std::vector<uint8_t> bytes(const A &a) {
  return std::vector<uint8_t>(std::begin(a), std::end(a));
}

inline std::vector<uint8_t> str(const std::string &s) {
  return std::vector<uint8_t>(s.begin(), s.end());
}

} // namespace test

#define CHECK(...) ::test::check(static_cast<bool>(__VA_ARGS__), #__VA_ARGS__, __FILE__, __LINE__)
#define TEST(name)                                                             \
  static void name();                                                          \
  static ::test::Register name##_reg(#name, name);                             \
  static void name()
#define TEST_MAIN()                                                            \
  int main() { return ::test::run(); }
