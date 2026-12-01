#pragma once

#include "../options.hpp"
#include "../serialize.hpp"
#include "../socket.hpp"
#include <atomic>
#include <concepts>
#include <string>
#include <string_view>

namespace ionet {

enum class Role { Initiator, Responder };

/// Why the last operation on a session failed.
enum class Error {
  None,
  Closed,        ///< connection closed, I/O error or timeout
  FrameTooLarge, ///< peer announced a frame above Options::max_frame_size
  Integrity,     ///< authentication tag mismatch (tampered or desynced data)
  Protocol,      ///< handshake failed, stack mismatch, malformed layer data
  Deserialize,   ///< frame received but does not decode as the requested type
};

inline const char *to_string(Error e) {
  switch (e) {
  case Error::None: return "none";
  case Error::Closed: return "connection closed";
  case Error::FrameTooLarge: return "frame too large";
  case Error::Integrity: return "integrity check failed";
  case Error::Protocol: return "protocol error";
  case Error::Deserialize: return "deserialization failed";
  }
  return "unknown";
}

namespace detail {

inline constexpr uint32_t protocol_version = 2;

/// Extra room above max_frame_size for layer overhead (tags, headers).
inline constexpr uint32_t frame_slack = 4096;

/// Writes one length-prefixed frame (u32 little-endian length + bytes).
inline bool write_frame(Socket &s, ByteView data) {
  if (data.size() > UINT32_MAX) {
    return false;
  }
  uint8_t hdr[4];
  uint32_t n = static_cast<uint32_t>(data.size());
  for (int i = 0; i < 4; ++i) {
    hdr[i] = static_cast<uint8_t>(n >> (8 * i));
  }
  return s.send_all(hdr, 4) && (data.empty() || s.send_all(data.data(),
                                                            data.size()));
}

enum class ReadResult { Ok, Closed, TooLarge };

/// Reads one frame, refusing to allocate more than `limit` bytes.
inline ReadResult read_frame(Socket &s, Bytes &out, uint64_t limit) {
  uint8_t hdr[4];
  if (!s.recv_all(hdr, 4)) {
    return ReadResult::Closed;
  }
  uint32_t n = uint32_t(hdr[0]) | (uint32_t(hdr[1]) << 8) |
               (uint32_t(hdr[2]) << 16) | (uint32_t(hdr[3]) << 24);
  if (n > limit) {
    return ReadResult::TooLarge;
  }
  out.resize(n);
  if (n > 0 && !s.recv_all(out.data(), n)) {
    return ReadResult::Closed;
  }
  return ReadResult::Ok;
}

} // namespace detail

/// Abstract base of every session type.
///
/// A concrete session is a stack of layers. PlainSession is the only
/// non-template layer: it sits next to the application. Every other layer
/// wraps another session type and sits closer to the network, so
///
///     EncryptedSession<CompressedSession<PlainSession>>
///
/// compresses outgoing data first and then encrypts it. Both peers must use
/// the same stack; the handshake rejects a mismatch.
///
/// A session may be used by one sending thread and one receiving thread at
/// the same time. Concurrent sends (or concurrent receives) need a lock.
class CommonSession {
public:
  virtual ~CommonSession() = default;

  // ---- transport ----------------------------------------------------------

  virtual Socket &socket() = 0;
  virtual const Options &options() const = 0;

  /// Layer stack as text, e.g. "Encrypted<Compressed<Plain>>".
  virtual std::string stack_name() const = 0;

  // ---- layer hooks --------------------------------------------------------
  // Called by the outer layer on its inner one. Applications use
  // handshake/send/recv instead.

  // Each hook returns Error::None on success.

  /// Runs this layer's part of the handshake (inner layers first).
  virtual Error layer_handshake(Role role) = 0;
  /// Application -> wire transform (inner layers first).
  virtual Error layer_encode(Bytes &data) = 0;
  /// Wire -> application transform (this layer first, then inner layers).
  virtual Error layer_decode(Bytes &data) = 0;

  // ---- application API ----------------------------------------------------

  /// Exchanges protocol version and stack name, then runs every layer's
  /// handshake. Uses Options::handshake_timeout. Shuts the socket down on
  /// failure.
  bool handshake(Role role) {
    Socket &s = socket();
    const Options &o = options();
    s.set_timeout(o.handshake_timeout);

    std::string hello = "IONET" + std::to_string(detail::protocol_version) +
                        ":" + stack_name();
    ByteView hello_view(reinterpret_cast<const uint8_t *>(hello.data()),
                        hello.size());
    Bytes peer;
    if (!detail::write_frame(s, hello_view)) {
      return fail(Error::Closed);
    }
    switch (detail::read_frame(s, peer, 1024)) {
    case detail::ReadResult::Ok: break;
    case detail::ReadResult::TooLarge: return fail(Error::Protocol);
    case detail::ReadResult::Closed: return fail(Error::Closed);
    }
    if (!std::equal(peer.begin(), peer.end(), hello_view.begin(),
                    hello_view.end())) {
      return fail(Error::Protocol);
    }
    if (Error e = layer_handshake(role); e != Error::None) {
      return fail(e);
    }
    s.set_timeout(o.io_timeout);
    ready_ = true;
    error_ = Error::None;
    return true;
  }

  bool handshake_initiator() { return handshake(Role::Initiator); }
  bool handshake_responder() { return handshake(Role::Responder); }

  /// True after a successful handshake while the socket is open.
  bool is_open() { return ready_ && socket().valid(); }

  /// Sends raw bytes through all layers as one frame.
  bool send_frame(ByteView payload) {
    if (!is_open()) {
      return fail(Error::Closed);
    }
    if (payload.size() > options().max_frame_size) {
      error_ = Error::FrameTooLarge; // local misuse; connection stays usable
      return false;
    }
    Bytes data(payload.begin(), payload.end());
    if (Error e = layer_encode(data); e != Error::None) {
      return fail(e);
    }
    if (!detail::write_frame(socket(), data)) {
      return fail(Error::Closed);
    }
    return true;
  }

  /// Receives one frame and decodes it through all layers.
  bool recv_frame(Bytes &out) {
    if (!is_open()) {
      return fail(Error::Closed);
    }
    uint64_t limit = uint64_t(options().max_frame_size) + detail::frame_slack;
    switch (detail::read_frame(socket(), out, limit)) {
    case detail::ReadResult::Ok: break;
    case detail::ReadResult::TooLarge: return fail(Error::FrameTooLarge);
    case detail::ReadResult::Closed: return fail(Error::Closed);
    }
    if (Error e = layer_decode(out); e != Error::None) {
      return fail(e);
    }
    if (out.size() > options().max_frame_size) {
      return fail(Error::FrameTooLarge);
    }
    return true;
  }

  /// Serializes `obj` and sends it as one frame.
  template <typename T> bool send(const T &obj) {
    Bytes data;
    try {
      write_data(data, obj);
    } catch (const SerializationError &) {
      error_ = Error::Deserialize;
      return false;
    }
    return send_frame(data);
  }

  /// Receives one frame and deserializes it into `obj`. A frame that does not
  /// match the type returns false with Error::Deserialize; the connection
  /// stays open.
  template <typename T> bool recv(T &obj) {
    Bytes data;
    if (!recv_frame(data)) {
      return false;
    }
    try {
      deserialize(ByteView(data), obj);
    } catch (const SerializationError &) {
      error_ = Error::Deserialize;
      return false;
    }
    return true;
  }

  /// Closes the connection. Safe to call more than once and from any thread.
  /// Only shuts the socket down: that wakes a thread blocked in send()/recv()
  /// and the descriptor is released exactly once, by the destructor, so it
  /// can never be reused while another thread still uses it.
  void close() {
    ready_ = false;
    socket().shutdown();
  }

  /// Reason for the last failure.
  Error error() const { return error_; }

protected:
  CommonSession() = default;
  CommonSession(const CommonSession &) = delete;
  CommonSession &operator=(const CommonSession &) = delete;
  CommonSession(CommonSession &&o) noexcept
      : error_(o.error_.load()), ready_(o.ready_.load()) {}
  CommonSession &operator=(CommonSession &&o) noexcept {
    error_ = o.error_.load();
    ready_ = o.ready_.load();
    return *this;
  }

  /// Records the error and shuts the connection down.
  bool fail(Error e) {
    error_ = e;
    close();
    return false;
  }

private:
  std::atomic<Error> error_{Error::None};
  std::atomic<bool> ready_{false};
};

/// A complete session type usable with Client and Server.
template <typename T>
concept Session = std::derived_from<T, CommonSession> &&
                  std::constructible_from<T, Socket, Options> &&
                  std::move_constructible<T>;

} // namespace ionet
