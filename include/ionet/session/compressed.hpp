#pragma once

#include "../compress/huffman.hpp"
#include "common.hpp"

namespace ionet {

/// Huffman-compresses every frame produced by `Inner`.
///
/// Put it inside EncryptedSession, not outside: ciphertext does not compress.
/// Compressing secrets together with attacker-controlled data before
/// encryption can leak the secrets through frame sizes (CRIME/BREACH).
template <Session Inner> class CompressedSession : public CommonSession {
public:
  explicit CompressedSession(Socket socket, Options options = {})
      : inner_(std::move(socket), options) {}

  CompressedSession(CompressedSession &&) noexcept = default;
  CompressedSession &operator=(CompressedSession &&) noexcept = default;

  Inner &inner() { return inner_; }

  Socket &socket() override { return inner_.socket(); }
  const Options &options() const override { return inner_.options(); }
  std::string stack_name() const override {
    return "Compressed<" + inner_.stack_name() + ">";
  }

  Error layer_handshake(Role role) override {
    return inner_.layer_handshake(role);
  }

  Error layer_encode(Bytes &data) override {
    if (Error e = inner_.layer_encode(data); e != Error::None) {
      return e;
    }
    data = huffman::compress(data);
    return Error::None;
  }

  Error layer_decode(Bytes &data) override {
    size_t limit = size_t(options().max_frame_size) + detail::frame_slack;
    auto plain = huffman::decompress(data, limit);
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
