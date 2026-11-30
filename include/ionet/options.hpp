#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace ionet {

/// Settings shared by every layer of a session.
struct Options {
  /// Largest frame accepted from the peer (after decompression too).
  /// Frames above this size close the connection instead of allocating.
  uint32_t max_frame_size = 16u << 20; // 16 MiB

  /// Send/receive timeout while the handshake runs. 0 disables it.
  std::chrono::milliseconds handshake_timeout{10'000};

  /// Send/receive timeout after the handshake. 0 means wait forever.
  std::chrono::milliseconds io_timeout{0};

  /// Timeout for establishing a TCP connection (Client only).
  std::chrono::milliseconds connect_timeout{10'000};
};

} // namespace ionet
