#pragma once

// Binary serialization. Wire format is little-endian regardless of the host;
// collection sizes and variant indices are uint32.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace ionet {

using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

/// Thrown by read_data on malformed or truncated input.
struct SerializationError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

namespace detail {

template <typename T>
concept HasSerialize = requires(const T t, Bytes &out) { t.serialize(out); };

template <typename T>
concept HasDeserialize = requires(T t, ByteView &in) { t.deserialize(in); };

template <typename T>
concept TupleLike = requires {
  typename std::tuple_size<std::remove_cvref_t<T>>::type;
} && !requires(T t) { t.begin(); };

template <typename T>
concept Number = std::is_arithmetic_v<T> && !std::is_same_v<T, bool>;

inline void need(const ByteView &in, uint64_t n) {
  if (in.size() < n) {
    throw SerializationError("ionet: buffer underrun");
  }
}

/// Element counts may not exceed the bytes left: every encoded element takes
/// at least one byte. This bounds allocations by the received frame size.
inline uint32_t read_count(ByteView &in);

template <typename T> void put_le(Bytes &out, T v) {
  using U = std::make_unsigned_t<T>;
  U u = static_cast<U>(v);
  for (size_t i = 0; i < sizeof(T); ++i) {
    out.push_back(static_cast<uint8_t>(u >> (8 * i)));
  }
}

template <typename T> T get_le(ByteView &in) {
  need(in, sizeof(T));
  using U = std::make_unsigned_t<T>;
  U u = 0;
  for (size_t i = 0; i < sizeof(T); ++i) {
    u |= static_cast<U>(static_cast<U>(in[i]) << (8 * i));
  }
  in = in.subspan(sizeof(T));
  return static_cast<T>(u);
}

inline void put_count(Bytes &out, size_t n) {
  if (n > std::numeric_limits<uint32_t>::max()) {
    throw SerializationError("ionet: collection too large");
  }
  put_le<uint32_t>(out, static_cast<uint32_t>(n));
}

inline uint32_t read_count(ByteView &in) {
  uint32_t n = get_le<uint32_t>(in);
  if (n > in.size()) {
    throw SerializationError("ionet: element count exceeds frame size");
  }
  return n;
}

} // namespace detail

// ---- declarations (so nested containers resolve in any order) -------------

template <detail::HasSerialize T> void write_data(Bytes &out, const T &obj);
template <detail::Number T> void write_data(Bytes &out, const T &obj);
template <typename T>
  requires std::is_enum_v<T>
void write_data(Bytes &out, const T &obj);
inline void write_data(Bytes &out, const bool &obj);
inline void write_data(Bytes &out, const std::string &obj);
template <typename T> void write_data(Bytes &out, const std::vector<T> &obj);
inline void write_data(Bytes &out, const std::vector<bool> &obj);
template <typename T, size_t N>
void write_data(Bytes &out, const std::array<T, N> &obj);
template <typename T> void write_data(Bytes &out, const std::set<T> &obj);
template <typename K, typename V>
void write_data(Bytes &out, const std::map<K, V> &obj);
template <typename T> void write_data(Bytes &out, const std::optional<T> &obj);
template <detail::TupleLike T> void write_data(Bytes &out, const T &obj);
template <typename... Ts>
void write_data(Bytes &out, const std::variant<Ts...> &obj);

template <detail::HasDeserialize T> void read_data(ByteView &in, T &obj);
template <detail::Number T> void read_data(ByteView &in, T &obj);
template <typename T>
  requires std::is_enum_v<T>
void read_data(ByteView &in, T &obj);
inline void read_data(ByteView &in, bool &obj);
inline void read_data(ByteView &in, std::string &obj);
template <typename T> void read_data(ByteView &in, std::vector<T> &obj);
inline void read_data(ByteView &in, std::vector<bool> &obj);
template <typename T, size_t N>
void read_data(ByteView &in, std::array<T, N> &obj);
template <typename T> void read_data(ByteView &in, std::set<T> &obj);
template <typename K, typename V>
void read_data(ByteView &in, std::map<K, V> &obj);
template <typename T> void read_data(ByteView &in, std::optional<T> &obj);
template <detail::TupleLike T> void read_data(ByteView &in, T &obj);
template <typename... Ts> void read_data(ByteView &in, std::variant<Ts...> &obj);

// ---- writers ---------------------------------------------------------------

template <detail::HasSerialize T> void write_data(Bytes &out, const T &obj) {
  obj.serialize(out);
}

template <detail::Number T> void write_data(Bytes &out, const T &obj) {
  if constexpr (std::is_floating_point_v<T>) {
    static_assert(std::numeric_limits<T>::is_iec559,
                  "ionet: only IEEE 754 floating point is supported");
    using U = std::conditional_t<sizeof(T) == 4, uint32_t, uint64_t>;
    static_assert(sizeof(T) == sizeof(U), "ionet: unsupported float size");
    U bits;
    std::memcpy(&bits, &obj, sizeof(T));
    detail::put_le<U>(out, bits);
  } else {
    detail::put_le<T>(out, obj);
  }
}

template <typename T>
  requires std::is_enum_v<T>
void write_data(Bytes &out, const T &obj) {
  write_data(out, static_cast<std::underlying_type_t<T>>(obj));
}

inline void write_data(Bytes &out, const bool &obj) {
  out.push_back(obj ? 1 : 0);
}

inline void write_data(Bytes &out, const std::string &obj) {
  detail::put_count(out, obj.size());
  out.insert(out.end(), obj.begin(), obj.end());
}

template <typename T> void write_data(Bytes &out, const std::vector<T> &obj) {
  detail::put_count(out, obj.size());
  if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, int8_t> ||
                std::is_same_v<T, char>) {
    const auto *p = reinterpret_cast<const uint8_t *>(obj.data());
    out.insert(out.end(), p, p + obj.size());
  } else {
    for (const auto &item : obj) {
      write_data(out, item);
    }
  }
}

inline void write_data(Bytes &out, const std::vector<bool> &obj) {
  detail::put_count(out, obj.size());
  for (bool b : obj) {
    out.push_back(b ? 1 : 0);
  }
}

template <typename T, size_t N>
void write_data(Bytes &out, const std::array<T, N> &obj) {
  for (const auto &item : obj) {
    write_data(out, item);
  }
}

template <typename T> void write_data(Bytes &out, const std::set<T> &obj) {
  detail::put_count(out, obj.size());
  for (const auto &item : obj) {
    write_data(out, item);
  }
}

template <typename K, typename V>
void write_data(Bytes &out, const std::map<K, V> &obj) {
  detail::put_count(out, obj.size());
  for (const auto &[key, val] : obj) {
    write_data(out, key);
    write_data(out, val);
  }
}

template <typename T>
void write_data(Bytes &out, const std::optional<T> &obj) {
  write_data(out, obj.has_value());
  if (obj) {
    write_data(out, *obj);
  }
}

template <detail::TupleLike T> void write_data(Bytes &out, const T &obj) {
  std::apply([&](const auto &...xs) { (write_data(out, xs), ...); }, obj);
}

template <typename... Ts>
void write_data(Bytes &out, const std::variant<Ts...> &obj) {
  if (obj.valueless_by_exception()) {
    throw SerializationError("ionet: valueless variant");
  }
  detail::put_le<uint32_t>(out, static_cast<uint32_t>(obj.index()));
  std::visit([&](const auto &x) { write_data(out, x); }, obj);
}

// ---- readers ---------------------------------------------------------------

template <detail::HasDeserialize T> void read_data(ByteView &in, T &obj) {
  obj.deserialize(in);
}

template <detail::Number T> void read_data(ByteView &in, T &obj) {
  if constexpr (std::is_floating_point_v<T>) {
    using U = std::conditional_t<sizeof(T) == 4, uint32_t, uint64_t>;
    U bits = detail::get_le<U>(in);
    std::memcpy(&obj, &bits, sizeof(T));
  } else {
    obj = detail::get_le<T>(in);
  }
}

template <typename T>
  requires std::is_enum_v<T>
void read_data(ByteView &in, T &obj) {
  std::underlying_type_t<T> v{};
  read_data(in, v);
  obj = static_cast<T>(v);
}

inline void read_data(ByteView &in, bool &obj) {
  detail::need(in, 1);
  if (in[0] > 1) {
    throw SerializationError("ionet: invalid bool");
  }
  obj = in[0] == 1;
  in = in.subspan(1);
}

inline void read_data(ByteView &in, std::string &obj) {
  uint32_t n = detail::read_count(in);
  obj.assign(reinterpret_cast<const char *>(in.data()), n);
  in = in.subspan(n);
}

template <typename T> void read_data(ByteView &in, std::vector<T> &obj) {
  uint32_t n = detail::read_count(in);
  obj.clear();
  if constexpr (std::is_same_v<T, uint8_t> || std::is_same_v<T, int8_t> ||
                std::is_same_v<T, char>) {
    obj.resize(n);
    if (n > 0) {
      std::memcpy(obj.data(), in.data(), n);
    }
    in = in.subspan(n);
  } else {
    obj.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
      T item{};
      read_data(in, item);
      obj.push_back(std::move(item));
    }
  }
}

inline void read_data(ByteView &in, std::vector<bool> &obj) {
  uint32_t n = detail::read_count(in);
  obj.clear();
  obj.reserve(n);
  for (uint32_t i = 0; i < n; ++i) {
    bool b = false;
    read_data(in, b);
    obj.push_back(b);
  }
}

template <typename T, size_t N>
void read_data(ByteView &in, std::array<T, N> &obj) {
  for (auto &item : obj) {
    read_data(in, item);
  }
}

template <typename T> void read_data(ByteView &in, std::set<T> &obj) {
  uint32_t n = detail::read_count(in);
  obj.clear();
  for (uint32_t i = 0; i < n; ++i) {
    T item{};
    read_data(in, item);
    obj.insert(std::move(item));
  }
}

template <typename K, typename V>
void read_data(ByteView &in, std::map<K, V> &obj) {
  uint32_t n = detail::read_count(in);
  obj.clear();
  for (uint32_t i = 0; i < n; ++i) {
    K key{};
    V val{};
    read_data(in, key);
    read_data(in, val);
    obj.emplace(std::move(key), std::move(val));
  }
}

template <typename T> void read_data(ByteView &in, std::optional<T> &obj) {
  bool has = false;
  read_data(in, has);
  if (has) {
    read_data(in, obj.emplace());
  } else {
    obj.reset();
  }
}

template <detail::TupleLike T> void read_data(ByteView &in, T &obj) {
  std::apply([&](auto &...xs) { (read_data(in, xs), ...); }, obj);
}

namespace detail {
template <typename V, size_t... I>
void read_variant(ByteView &in, uint32_t index, V &obj,
                  std::index_sequence<I...>) {
  ((index == I ? (void)read_data(in, obj.template emplace<I>()) : (void)0),
   ...);
}
} // namespace detail

template <typename... Ts>
void read_data(ByteView &in, std::variant<Ts...> &obj) {
  uint32_t index = detail::get_le<uint32_t>(in);
  if (index >= sizeof...(Ts)) {
    throw SerializationError("ionet: invalid variant index");
  }
  detail::read_variant(in, index, obj, std::index_sequence_for<Ts...>{});
}

// ---- helpers ---------------------------------------------------------------

template <typename T> Bytes serialize(const T &obj) {
  Bytes out;
  write_data(out, obj);
  return out;
}

/// Deserializes a whole buffer. Trailing bytes are an error.
template <typename T> void deserialize(ByteView in, T &obj) {
  read_data(in, obj);
  if (!in.empty()) {
    throw SerializationError("ionet: trailing bytes after object");
  }
}

} // namespace ionet

/// Makes a struct serializable. Fields are written in the listed order.
#define SERIALIZABLE(...)                                                      \
  void serialize(::ionet::Bytes &ionet_out_) const {                           \
    [&](const auto &...ionet_xs_) {                                            \
      (::ionet::write_data(ionet_out_, ionet_xs_), ...);                       \
    }(__VA_ARGS__);                                                            \
  }                                                                            \
  void deserialize(::ionet::ByteView &ionet_in_) {                             \
    [&](auto &...ionet_xs_) {                                                  \
      (::ionet::read_data(ionet_in_, ionet_xs_), ...);                         \
    }(__VA_ARGS__);                                                            \
  }
