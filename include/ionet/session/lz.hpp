#pragma once

#include "../compress/lz4.hpp"
#include "common.hpp"

namespace ionet {

/// LZ4-compresses every frame produced by `Inner`.
///
/// Put it inside EncryptedSession, not outside: ciphertext does not compress.
/// Compressing secrets together with attacker-controlled data before
/// encryption can leak the secrets through frame sizes (CRIME/BREACH).
template <Session Inner> class LzSession : public CommonSession {
public:
  explicit LzSession(Socket socket, Options options = {})
      : inner_(std::move(socket), options) {}

  LzSession(LzSession &&) noexcept = default;
  LzSession &operator=(LzSession &&) noexcept = default;

  Inner &inner() { return inner_; }

  Socket &socket() override { return inner_.socket(); }
  const Options &options() const override { return inner_.options(); }
  std::string stack_name() const override {
    return "Lz<" + inner_.stack_name() + ">";
  }

  Error layer_handshake(Role role) override {
    return inner_.layer_handshake(role);
  }

  Error layer_encode(Bytes &data) override {
    if (Error e = inner_.layer_encode(data); e != Error::None) {
      return e;
    }
    data = lz4::compress(data);
    return Error::None;
  }

  Error layer_decode(Bytes &data) override {
    size_t limit = size_t(options().max_frame_size) + detail::frame_slack;
    auto plain = lz4::decompress(data, limit);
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
