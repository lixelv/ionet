#pragma once

// Cryptographically secure randomness from the operating system.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

namespace ionet::crypto {

/// Fills `out` with OS entropy (getentropy). Throws std::runtime_error.
inline void random_bytes(std::span<uint8_t> out) {
  size_t pos = 0;
  while (pos < out.size()) {
    size_t chunk = std::min<size_t>(256, out.size() - pos);
    if (::getentropy(out.data() + pos, chunk) != 0) {
      if (errno == EINTR) {
        continue;
      }
      throw std::runtime_error("getentropy() failed");
    }
    pos += chunk;
  }
}

} // namespace ionet::crypto
