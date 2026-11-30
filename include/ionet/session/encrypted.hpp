#pragma once

#include "../crypto/aead.hpp"
#include "../crypto/sha256.hpp"
#include "../crypto/x25519.hpp"
#include "common.hpp"
#include <cstring>

namespace ionet {

/// Encrypts and authenticates every frame produced by `Inner`.
///
/// Handshake: both sides send an ephemeral X25519 public key. The shared
/// secret goes through HKDF-SHA256 (salted with a hash of the protocol name,
/// the layer stack and both public keys) to give one key per direction.
/// Each side then proves it holds the keys with an empty authenticated frame.
/// Low-order public keys (all-zero shared secret) are rejected.
///
/// Frames: ChaCha20-Poly1305 with a 64-bit per-direction counter as nonce,
/// so modified, replayed, reordered or dropped frames fail authentication.
///
/// There is no peer authentication: an active man-in-the-middle can run a
/// separate handshake with each side. Authenticate the peer at a higher
/// level if that matters.
template <Session Inner> class EncryptedSession : public CommonSession {
public:
  static constexpr size_t tag_size = crypto::Poly1305::tag_size;

  explicit EncryptedSession(Socket socket, Options options = {})
      : inner_(std::move(socket), options) {}

  EncryptedSession(EncryptedSession &&) noexcept = default;
  EncryptedSession &operator=(EncryptedSession &&) noexcept = default;

  Inner &inner() { return inner_; }

  Socket &socket() override { return inner_.socket(); }
  const Options &options() const override { return inner_.options(); }
  std::string stack_name() const override {
    return "Encrypted<" + inner_.stack_name() + ">";
  }

  Error layer_handshake(Role role) override {
    if (Error e = inner_.layer_handshake(role); e != Error::None) {
      return e;
    }
    return own_handshake(role);
  }

  Error layer_encode(Bytes &data) override {
    if (Error e = inner_.layer_encode(data); e != Error::None) {
      return e;
    }
    return seal(data, {}) ? Error::None : Error::Protocol;
  }

  Error layer_decode(Bytes &data) override {
    if (Error e = open(data, {}); e != Error::None) {
      return e;
    }
    return inner_.layer_decode(data);
  }

private:
  using Nonce = std::array<uint8_t, crypto::ChaCha20::nonce_size>;

  static Nonce make_nonce(uint64_t counter) {
    Nonce n{};
    crypto::store64_le(n.data() + 4, counter);
    return n;
  }

  bool seal(Bytes &data, ByteView ad) {
    if (tx_counter_ == UINT64_MAX) {
      return false;
    }
    Nonce n = make_nonce(tx_counter_++);
    auto tag = crypto::aead_seal(tx_key_.view(), n, ad, data);
    data.insert(data.end(), tag.begin(), tag.end());
    return true;
  }

  Error open(Bytes &data, ByteView ad) {
    if (data.size() < tag_size || rx_counter_ == UINT64_MAX) {
      return Error::Integrity;
    }
    size_t body = data.size() - tag_size;
    std::array<uint8_t, tag_size> tag;
    std::memcpy(tag.data(), data.data() + body, tag_size);
    Nonce n = make_nonce(rx_counter_);
    if (!crypto::aead_open(rx_key_.view(), n, ad,
                           std::span<uint8_t>(data.data(), body), tag)) {
      return Error::Integrity;
    }
    ++rx_counter_;
    data.resize(body);
    return Error::None;
  }

  Error own_handshake(Role role) {
    Socket &s = socket();
    auto local = crypto::KeyPair::generate();

    if (!detail::write_frame(s, local.public_key)) {
      return Error::Closed;
    }
    Bytes peer_bytes;
    switch (detail::read_frame(s, peer_bytes, 64)) {
    case detail::ReadResult::Ok: break;
    case detail::ReadResult::TooLarge: return Error::Protocol;
    case detail::ReadResult::Closed: return Error::Closed;
    }
    if (peer_bytes.size() != 32) {
      return Error::Protocol;
    }
    crypto::PublicKey peer;
    std::memcpy(peer.data(), peer_bytes.data(), 32);

    auto shared = crypto::x25519(local.private_key, peer);
    if (!shared) {
      return Error::Protocol; // low-order point
    }

    const auto &pub_i = role == Role::Initiator ? local.public_key : peer;
    const auto &pub_r = role == Role::Initiator ? peer : local.public_key;
    static constexpr std::string_view proto =
        "ionet/2 X25519 ChaCha20-Poly1305 HKDF-SHA256";
    std::string stack = stack_name();
    crypto::Sha256 th;
    th.update({reinterpret_cast<const uint8_t *>(proto.data()), proto.size()});
    th.update({reinterpret_cast<const uint8_t *>(stack.data()), stack.size()});
    th.update(pub_i).update(pub_r);
    auto transcript = th.finish();

    auto prk = crypto::hkdf_extract(transcript, shared->view());
    crypto::Secret<32> i2r, r2i;
    static constexpr std::string_view info_i2r = "ionet i2r";
    static constexpr std::string_view info_r2i = "ionet r2i";
    crypto::hkdf_expand(prk, {reinterpret_cast<const uint8_t *>(info_i2r.data()),
                              info_i2r.size()},
                        i2r.bytes);
    crypto::hkdf_expand(prk, {reinterpret_cast<const uint8_t *>(info_r2i.data()),
                              info_r2i.size()},
                        r2i.bytes);
    crypto::secure_zero(prk.data(), prk.size());

    tx_key_ = role == Role::Initiator ? i2r : r2i;
    rx_key_ = role == Role::Initiator ? r2i : i2r;
    tx_counter_ = 0;
    rx_counter_ = 0;

    // Key confirmation: an empty frame authenticated over the transcript.
    Bytes confirm;
    if (!seal(confirm, transcript) || !detail::write_frame(s, confirm)) {
      return Error::Closed;
    }
    Bytes reply;
    switch (detail::read_frame(s, reply, 64)) {
    case detail::ReadResult::Ok: break;
    case detail::ReadResult::TooLarge: return Error::Protocol;
    case detail::ReadResult::Closed: return Error::Closed;
    }
    if (open(reply, transcript) != Error::None || !reply.empty()) {
      return Error::Integrity;
    }
    return Error::None;
  }

  Inner inner_;
  crypto::Secret<32> tx_key_;
  crypto::Secret<32> rx_key_;
  uint64_t tx_counter_ = 0;
  uint64_t rx_counter_ = 0;
};

} // namespace ionet
