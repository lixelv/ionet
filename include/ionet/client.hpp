#pragma once

#include "session/common.hpp"
#include <stdexcept>
#include <string>

namespace ionet {

/// Thrown when the handshake with the peer fails.
struct HandshakeError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

/// Connects to a server and runs the handshake as initiator.
/// The session type must match the server's exactly.
///
///     Client<EncryptedSession<PlainSession>> c("example.com", 8080);
///     c.send(std::string("hi"));
template <Session S> class Client {
public:
  /// Throws NetworkError (resolve/connect) or HandshakeError.
  Client(const std::string &host, uint16_t port, Options options = {})
      : session_(Socket::connect(host, port, options.connect_timeout),
                 options) {
    if (!session_.handshake_initiator()) {
      throw HandshakeError(std::string("ionet: handshake failed: ") +
                           to_string(session_.error()));
    }
  }

  S &session() { return session_; }

  template <typename T> bool send(const T &obj) { return session_.send(obj); }
  template <typename T> bool recv(T &obj) { return session_.recv(obj); }
  bool is_open() { return session_.is_open(); }
  Error error() const { return session_.error(); }
  void close() { session_.close(); }

private:
  S session_;
};

} // namespace ionet
