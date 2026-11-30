#pragma once

#include "common.hpp"

namespace ionet {

/// Innermost layer: owns the socket and passes data through unchanged.
/// The only session type that is not a template.
class PlainSession : public CommonSession {
public:
  explicit PlainSession(Socket socket, Options options = {})
      : socket_(std::move(socket)), options_(options) {}

  PlainSession(PlainSession &&) noexcept = default;
  PlainSession &operator=(PlainSession &&) noexcept = default;

  Socket &socket() override { return socket_; }
  const Options &options() const override { return options_; }
  std::string stack_name() const override { return "Plain"; }

  Error layer_handshake(Role) override { return Error::None; }
  Error layer_encode(Bytes &) override { return Error::None; }
  Error layer_decode(Bytes &) override { return Error::None; }

private:
  Socket socket_;
  Options options_;
};

} // namespace ionet
