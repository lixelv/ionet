#pragma once

#include "../compress/deflate.hpp"
#include "common.hpp"

namespace ionet {

/// DEFLATE-compresses (RFC 1951) every frame produced by `Inner`.
///
/// Put it inside EncryptedSession, not outside: ciphertext does not compress.
/// Compressing secrets together with attacker-controlled data before
/// encryption can leak the secrets through frame sizes (CRIME/BREACH).
template <Session Inner> class DeflateSession : public CommonSession {
public:
  explicit DeflateSession(Socket socket, Options options = {})
      : inner_(std::move(socket), options) {}

  DeflateSession(DeflateSession &&) noexcept = default;
  DeflateSession &operator=(DeflateSession &&) noexcept = default;

  Inner &inner() { return inner_; }

  Socket &socket() override { return inner_.socket(); }
  const Options &options() const override { return inner_.options(); }
  std::string stack_name() const override {
    return "Deflate<" + inner_.stack_name() + ">";
  }

  Error layer_handshake(Role role) override {
    return inner_.layer_handshake(role);
  }

  Error layer_encode(Bytes &data) override {
    if (Error e = inner_.layer_encode(data); e != Error::None) {
      return e;
    }
    data = deflate::compress(data);
    return Error::None;
  }

  Error layer_decode(Bytes &data) override {
    size_t limit = size_t(options().max_frame_size) + detail::frame_slack;
    auto plain = deflate::decompress(data, limit);
    if (!plain) {
      return Error::Protocol;
    }
    data = std::move(*plain);
    return inner_.layer_decode(data);
  }

private:
  Inner inner_;
};

} // namespace ionet
