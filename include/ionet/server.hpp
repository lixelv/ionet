#pragma once

#include "session/common.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

namespace ionet {

/// Accepts connections and runs the handshake as responder.
/// Only clients using exactly the same session type `S` get through.
template <Session S> class Server {
public:
  using Handler = std::function<void(S &)>;

  /// Binds and listens. An empty host listens on all interfaces; port 0
  /// picks a free port (see port()). Throws NetworkError.
  explicit Server(uint16_t port, Options options = {}, std::string host = "",
                  size_t max_connections = 1024)
      : listener_(Socket::listen(host, port)), options_(options),
        max_connections_(max_connections) {
    int fds[2];
    if (::pipe(fds) != 0) {
      throw NetworkError(detail::errno_text("ionet: pipe"));
    }
    wake_read_ = fds[0];
    wake_write_ = fds[1];
    ::fcntl(wake_read_, F_SETFD, FD_CLOEXEC);
    ::fcntl(wake_write_, F_SETFD, FD_CLOEXEC);
    ::fcntl(wake_write_, F_SETFL, O_NONBLOCK);
  }

  Server(const Server &) = delete;
  Server &operator=(const Server &) = delete;

  /// Stops the server and waits for running handlers to return.
  ~Server() {
    stop();
    wait_idle();
    ::close(wake_read_);
    ::close(wake_write_);
  }

  uint16_t port() const { return listener_.local_port(); }

  /// Number of connections currently served by listen_loop.
  size_t active_connections() const { return active_; }

  /// Accepts one connection and runs the handshake in the calling thread
  /// (bounded by Options::handshake_timeout). Returns nullopt if the
  /// handshake failed or the server was stopped.
  std::optional<S> accept_one() {
    Socket c = wait_accept();
    if (!c) {
      return std::nullopt;
    }
    S session(std::move(c), options_);
    if (!session.handshake_responder()) {
      return std::nullopt;
    }
    return std::optional<S>(std::move(session));
  }

  /// Serves connections until stop(). Each connection gets its own thread,
  /// which runs the handshake and then `handler`. Connections beyond
  /// max_connections are closed right away. Exceptions thrown by the handler
  /// close that connection only. Returns after stop() once every handler
  /// has returned.
  void listen_loop(Handler handler) {
    while (!stopping_) {
      Socket c = wait_accept();
      if (!c) {
        continue;
      }
      if (active_ >= max_connections_) {
        continue; // `c` closes here
      }
      int fd = c.fd();
      {
        std::lock_guard lock(mutex_);
        if (stopping_) {
          break;
        }
        open_fds_.insert(fd);
        ++active_;
      }
      try {
        std::thread([this, handler, c = std::move(c), fd]() mutable {
          serve(handler, std::move(c), fd);
        }).detach();
      } catch (...) {
        // Thread creation failed; `c` was not moved out. Drop the client.
        finish(fd);
      }
    }
    wait_idle();
  }

  /// Stops accepting and shuts down every open connection so that blocked
  /// handlers return. Thread-safe, idempotent, callable from a handler.
  void stop() {
    std::lock_guard lock(mutex_);
    if (stopping_.exchange(true)) {
      return;
    }
    char b = 1;
    [[maybe_unused]] auto n = ::write(wake_write_, &b, 1);
    for (int fd : open_fds_) {
      ::shutdown(fd, SHUT_RDWR);
    }
  }

  bool stopped() const { return stopping_; }

private:
  void serve(const Handler &handler, Socket c, int fd) {
    try {
      S session(std::move(c), options_);
      if (session.handshake_responder() && !stopping_) {
        handler(session);
      }
    } catch (...) {
      // A failing handler must not take the server down.
    }
    finish(fd);
  }

  /// Unregisters `fd` before it is closed, so stop() never shuts down a
  /// descriptor number that was reused by someone else.
  void finish(int fd) {
    std::lock_guard lock(mutex_);
    open_fds_.erase(fd);
    --active_;
    idle_.notify_all();
  }

  void wait_idle() {
    std::unique_lock lock(mutex_);
    idle_.wait(lock, [this] { return active_ == 0; });
  }

  /// Waits for a connection or stop(). Invalid socket when stopped or on a
  /// transient accept error.
  Socket wait_accept() {
    pollfd p[2] = {{listener_.fd(), POLLIN, 0}, {wake_read_, POLLIN, 0}};
    while (!stopping_) {
      int n = ::poll(p, 2, -1);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        return Socket();
      }
      if (p[1].revents != 0) {
        return Socket();
      }
      if (p[0].revents & POLLIN) {
        int fd = ::accept(listener_.fd(), nullptr, nullptr);
        if (fd >= 0) {
          Socket s(fd);
          int one = 1;
          ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
          return s;
        }
        if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS ||
            errno == ENOMEM) {
          // Out of resources: back off instead of spinning.
          std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return Socket();
      }
    }
    return Socket();
  }

  Socket listener_;
  Options options_;
  size_t max_connections_;
  int wake_read_ = -1;
  int wake_write_ = -1;
  std::atomic<bool> stopping_{false};
  std::atomic<size_t> active_{0};
  std::mutex mutex_;
  std::condition_variable idle_;
  std::set<int> open_fds_;
};

} // namespace ionet
