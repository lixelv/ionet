#pragma once

// RAII wrapper around a POSIX TCP socket.

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>

namespace ionet {

/// Thrown when a socket cannot be created, connected or bound.
struct NetworkError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

namespace detail {
#if defined(MSG_NOSIGNAL)
inline constexpr int send_flags = MSG_NOSIGNAL;
#else
inline constexpr int send_flags = 0;
#endif

inline std::string errno_text(const char *what) {
  return std::string(what) + ": " + std::strerror(errno);
}
} // namespace detail

/// Owns a socket descriptor and closes it on destruction. Move-only.
class Socket {
public:
  Socket() = default;
  explicit Socket(int fd) : fd_(fd) { prepare(); }

  Socket(const Socket &) = delete;
  Socket &operator=(const Socket &) = delete;

  Socket(Socket &&o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
  Socket &operator=(Socket &&o) noexcept {
    if (this != &o) {
      close();
      fd_ = std::exchange(o.fd_, -1);
    }
    return *this;
  }

  ~Socket() { close(); }

  int fd() const { return fd_; }
  bool valid() const { return fd_ >= 0; }
  explicit operator bool() const { return valid(); }

  /// Gives up ownership without closing.
  int release() { return std::exchange(fd_, -1); }

  void close() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  /// Wakes up any thread blocked on this socket; the descriptor stays open.
  void shutdown() {
    if (fd_ >= 0) {
      ::shutdown(fd_, SHUT_RDWR);
    }
  }

  /// Sends all bytes. Never raises SIGPIPE. False on error or timeout.
  bool send_all(const void *data, size_t len) {
    const auto *p = static_cast<const uint8_t *>(data);
    while (len > 0) {
      ssize_t n = ::send(fd_, p, len, detail::send_flags);
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n <= 0) {
        return false;
      }
      p += n;
      len -= static_cast<size_t>(n);
    }
    return true;
  }

  /// Receives exactly `len` bytes. False on EOF, error or timeout.
  bool recv_all(void *data, size_t len) {
    auto *p = static_cast<uint8_t *>(data);
    while (len > 0) {
      ssize_t n = ::recv(fd_, p, len, 0);
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n <= 0) {
        return false;
      }
      p += n;
      len -= static_cast<size_t>(n);
    }
    return true;
  }

  /// Sets SO_RCVTIMEO and SO_SNDTIMEO. Zero disables the timeout.
  bool set_timeout(std::chrono::milliseconds t) {
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(t.count() / 1000);
    tv.tv_usec = static_cast<suseconds_t>((t.count() % 1000) * 1000);
    return ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
           ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
  }

  /// Port the socket is bound to locally.
  uint16_t local_port() const {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(fd_, reinterpret_cast<sockaddr *>(&ss), &len) != 0) {
      return 0;
    }
    if (ss.ss_family == AF_INET) {
      return ntohs(reinterpret_cast<sockaddr_in *>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
      return ntohs(reinterpret_cast<sockaddr_in6 *>(&ss)->sin6_port);
    }
    return 0;
  }

  /// Resolves `host` (name, IPv4 or IPv6) and connects to the first address
  /// that answers within `timeout`. Throws NetworkError.
  static Socket connect(const std::string &host, uint16_t port,
                        std::chrono::milliseconds timeout) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *res = nullptr;
    std::string service = std::to_string(port);
    int rc = ::getaddrinfo(host.c_str(), service.c_str(), &hints, &res);
    if (rc != 0) {
      throw NetworkError("ionet: cannot resolve " + host + ": " +
                         ::gai_strerror(rc));
    }

    std::string last_error = "no addresses";
    for (addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
      Socket s(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
      if (!s) {
        last_error = detail::errno_text("socket");
        continue;
      }
      if (s.connect_with_timeout(ai->ai_addr, ai->ai_addrlen, timeout,
                                 last_error)) {
        ::freeaddrinfo(res);
        int one = 1;
        ::setsockopt(s.fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        return s;
      }
    }
    ::freeaddrinfo(res);
    throw NetworkError("ionet: cannot connect to " + host + ":" + service +
                       ": " + last_error);
  }

  /// Creates a listening socket. An empty host listens on all interfaces
  /// (IPv6 dual-stack when available, otherwise IPv4). Port 0 picks a free
  /// port, see local_port(). Throws NetworkError.
  static Socket listen(const std::string &host, uint16_t port,
                       int backlog = 128) {
    if (host.empty()) {
      sockaddr_in6 a6{};
      a6.sin6_family = AF_INET6;
      a6.sin6_port = htons(port);
      a6.sin6_addr = in6addr_any;
      Socket s(::socket(AF_INET6, SOCK_STREAM, 0));
      if (s) {
        int off = 0;
        ::setsockopt(s.fd_, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
        std::string err;
        if (s.bind_listen(reinterpret_cast<sockaddr *>(&a6), sizeof(a6),
                          backlog, err)) {
          return s;
        }
      }
      return listen("0.0.0.0", port, backlog);
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo *res = nullptr;
    std::string service = std::to_string(port);
    int rc = ::getaddrinfo(host.c_str(), service.c_str(), &hints, &res);
    if (rc != 0) {
      throw NetworkError("ionet: cannot resolve " + host + ": " +
                         ::gai_strerror(rc));
    }
    std::string last_error = "no addresses";
    for (addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
      Socket s(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
      if (!s) {
        last_error = detail::errno_text("socket");
        continue;
      }
      if (s.bind_listen(ai->ai_addr, ai->ai_addrlen, backlog, last_error)) {
        ::freeaddrinfo(res);
        return s;
      }
    }
    ::freeaddrinfo(res);
    throw NetworkError("ionet: cannot listen on " + host + ":" + service +
                       ": " + last_error);
  }

private:
  void prepare() {
#if defined(SO_NOSIGPIPE)
    if (fd_ >= 0) {
      int one = 1;
      ::setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
    if (fd_ >= 0) {
      ::fcntl(fd_, F_SETFD, FD_CLOEXEC);
    }
  }

  bool bind_listen(const sockaddr *addr, socklen_t len, int backlog,
                   std::string &err) {
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (::bind(fd_, addr, len) != 0) {
      err = detail::errno_text("bind");
      return false;
    }
    if (::listen(fd_, backlog) != 0) {
      err = detail::errno_text("listen");
      return false;
    }
    return true;
  }

  bool connect_with_timeout(const sockaddr *addr, socklen_t len,
                            std::chrono::milliseconds timeout,
                            std::string &err) {
    int flags = ::fcntl(fd_, F_GETFL, 0);
    ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
    int rc = ::connect(fd_, addr, len);
    if (rc != 0 && errno != EINPROGRESS) {
      err = detail::errno_text("connect");
      return false;
    }
    if (rc != 0) {
      pollfd p{fd_, POLLOUT, 0};
      int wait = timeout.count() > 0 ? static_cast<int>(timeout.count()) : -1;
      int n;
      do {
        n = ::poll(&p, 1, wait);
      } while (n < 0 && errno == EINTR);
      if (n == 0) {
        err = "connect: timed out";
        return false;
      }
      if (n < 0) {
        err = detail::errno_text("poll");
        return false;
      }
      int so_error = 0;
      socklen_t sl = sizeof(so_error);
      ::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so_error, &sl);
      if (so_error != 0) {
        err = std::string("connect: ") + std::strerror(so_error);
        return false;
      }
    }
    ::fcntl(fd_, F_SETFL, flags);
    return true;
  }

  int fd_ = -1;
};

} // namespace ionet
