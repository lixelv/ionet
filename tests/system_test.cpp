#include "ionet/ionet.hpp"
#include "test.hpp"

#include <atomic>
#include <chrono>
#include <thread>

using namespace ionet;
using namespace std::chrono_literals;

using Secure = EncryptedSession<CompressedSession<PlainSession>>;

struct Packet {
  std::string text;
  uint64_t id = 0;
  std::vector<int32_t> values;
  SERIALIZABLE(text, id, values)
  bool operator==(const Packet &) const = default;
};

static Options opts() {
  Options o;
  o.handshake_timeout = 3s;
  o.io_timeout = 10s;
  return o;
}

/// Runs server.listen_loop on a background thread; stops it on destruction.
template <typename S> struct Running {
  Server<S> server;
  std::thread thread;

  Running(typename Server<S>::Handler handler, Options o = opts(),
          size_t max_connections = 1024)
      : server(0, o, "127.0.0.1", max_connections),
        thread([this, h = std::move(handler)] { server.listen_loop(h); }) {}

  ~Running() {
    server.stop();
    thread.join();
  }

  uint16_t port() const { return server.port(); }
};

/// Echo handler: replies with the same Packet until the peer leaves.
template <typename S> static void echo(S &s) {
  Packet p;
  while (s.recv(p)) {
    if (!s.send(p)) {
      return;
    }
  }
}

template <typename S> static bool echo_roundtrip(uint16_t port, int messages) {
  Client<S> c("127.0.0.1", port, opts());
  for (int i = 0; i < messages; ++i) {
    Packet out{"hello #" + std::to_string(i), uint64_t(i), {i, i + 1}}, in;
    if (!c.send(out) || !c.recv(in) || !(in == out)) {
      return false;
    }
  }
  return true;
}

TEST(EchoForEveryStack) {
  {
    Running<PlainSession> r(echo<PlainSession>);
    CHECK(echo_roundtrip<PlainSession>(r.port(), 10));
  }
  {
    Running<EncryptedSession<PlainSession>> r(echo<EncryptedSession<PlainSession>>);
    CHECK(echo_roundtrip<EncryptedSession<PlainSession>>(r.port(), 10));
  }
  {
    Running<Secure> r(echo<Secure>);
    CHECK(echo_roundtrip<Secure>(r.port(), 10));
  }
}

TEST(LargePayload) {
  Running<Secure> r([](Secure &s) {
    std::vector<uint8_t> data;
    if (s.recv(data)) {
      s.send(data);
    }
  });
  Client<Secure> c("127.0.0.1", r.port(), opts());
  std::vector<uint8_t> sent(1 << 20), got;
  for (size_t i = 0; i < sent.size(); ++i) {
    sent[i] = uint8_t((i * 7 + 13) & 0xff);
  }
  CHECK(c.send(sent));
  CHECK(c.recv(got));
  CHECK(got == sent);
}

TEST(ManyConcurrentClients) {
  Running<Secure> r(echo<Secure>);
  std::atomic<int> ok{0};
  std::vector<std::thread> clients;
  for (int i = 0; i < 16; ++i) {
    clients.emplace_back([&] {
      try {
        ok += echo_roundtrip<Secure>(r.port(), 25);
      } catch (...) {
      }
    });
  }
  for (auto &t : clients) {
    t.join();
  }
  CHECK(ok == 16);
}

TEST(MismatchedClientIsRejected) {
  Running<Secure> r(echo<Secure>);
  bool threw = false;
  try {
    Client<PlainSession> c("127.0.0.1", r.port(), opts());
  } catch (const HandshakeError &) {
    threw = true;
  }
  CHECK(threw);
  CHECK(echo_roundtrip<Secure>(r.port(), 3)); // server keeps working
}

static Socket raw_connect(uint16_t port) {
  return Socket::connect("127.0.0.1", port, 3s);
}

TEST(SilentClientDoesNotBlockOthers) {
  // v1 ran the handshake in the accept loop: one silent client froze it.
  Running<Secure> r(echo<Secure>);
  Socket silent = raw_connect(r.port());
  std::this_thread::sleep_for(100ms);
  auto start = std::chrono::steady_clock::now();
  CHECK(echo_roundtrip<Secure>(r.port(), 3));
  CHECK(std::chrono::steady_clock::now() - start < 2s);
}

TEST(HugeLengthPrefixDoesNotCrashServer) {
  // v1 died with std::bad_alloc in the handler thread.
  std::atomic<int> errors{0};
  Running<PlainSession> r([&](PlainSession &s) {
    std::string msg;
    while (s.recv(msg)) {
      s.send(msg);
    }
    if (s.error() == Error::FrameTooLarge) {
      ++errors;
    }
  });
  {
    Socket s = raw_connect(r.port());
    std::string hello = "IONET2:Plain";
    detail::write_frame(s, ByteView(reinterpret_cast<const uint8_t *>(hello.data()),
                                    hello.size()));
    Bytes reply;
    detail::read_frame(s, reply, 1024);
    uint8_t hdr[4] = {0xff, 0xff, 0xff, 0xff};
    s.send_all(hdr, 4);
    uint8_t b;
    s.recv_all(&b, 1); // returns when the server drops us
  }
  CHECK(errors == 1);
  CHECK(echo_roundtrip<PlainSession>(r.port(), 1) == false); // Packet != string
  Client<PlainSession> c("127.0.0.1", r.port(), opts());
  std::string got;
  CHECK(c.send(std::string("still alive")));
  CHECK(c.recv(got));
  CHECK(got == "still alive");
}

TEST(HandlerExceptionDoesNotStopServer) {
  Running<PlainSession> r([](PlainSession &s) {
    std::string msg;
    s.recv(msg);
    if (msg == "boom") {
      throw std::runtime_error("handler failed");
    }
    s.send(msg);
  });
  {
    Client<PlainSession> c("127.0.0.1", r.port(), opts());
    c.send(std::string("boom"));
    std::string got;
    CHECK(!c.recv(got));
  }
  Client<PlainSession> c("127.0.0.1", r.port(), opts());
  std::string got;
  CHECK(c.send(std::string("ok")));
  CHECK(c.recv(got));
  CHECK(got == "ok");
}

TEST(WritingToDisconnectedClientDoesNotKillProcess) {
  // v1: SIGPIPE terminated the whole server.
  std::atomic<bool> send_failed{false};
  Running<PlainSession> r([&](PlainSession &s) {
    std::string msg;
    s.recv(msg);
    std::this_thread::sleep_for(200ms); // client is gone by now
    std::vector<uint8_t> big(1 << 20, 7);
    for (int i = 0; i < 50 && !send_failed; ++i) {
      if (!s.send(big)) {
        send_failed = true;
      }
    }
  });
  {
    Client<PlainSession> c("127.0.0.1", r.port(), opts());
    c.send(std::string("bye"));
  }
  for (int i = 0; i < 100 && !send_failed; ++i) {
    std::this_thread::sleep_for(20ms);
  }
  CHECK(send_failed);
}

TEST(StopUnblocksListenLoopAndHandlers) {
  Server<Secure> server(0, opts(), "127.0.0.1");
  std::atomic<bool> handler_started{false}, handler_returned{false};
  std::thread loop([&] {
    server.listen_loop([&](Secure &s) {
      handler_started = true;
      Packet p;
      while (s.recv(p)) { // blocks: the client never sends
      }
      handler_returned = true;
    });
  });
  Client<Secure> c("127.0.0.1", server.port(), opts());
  for (int i = 0; i < 200 && !handler_started; ++i) {
    std::this_thread::sleep_for(10ms);
  }
  CHECK(server.active_connections() == 1);
  auto start = std::chrono::steady_clock::now();
  server.stop();
  loop.join();
  CHECK(std::chrono::steady_clock::now() - start < 2s);
  CHECK(handler_returned);
  CHECK(server.active_connections() == 0);
  server.stop(); // idempotent
}

TEST(ConnectionLimit) {
  std::atomic<bool> release{false};
  Running<PlainSession> r(
      [&](PlainSession &s) {
        while (!release) {
          std::this_thread::sleep_for(5ms);
        }
        s.send(std::string("done"));
      },
      opts(), /*max_connections=*/1);

  Client<PlainSession> first("127.0.0.1", r.port(), opts());
  for (int i = 0; i < 100 && r.server.active_connections() == 0; ++i) {
    std::this_thread::sleep_for(10ms);
  }
  bool rejected = false;
  try {
    Client<PlainSession> second("127.0.0.1", r.port(), opts());
  } catch (const HandshakeError &) {
    rejected = true;
  }
  CHECK(rejected);

  release = true;
  std::string got;
  CHECK(first.recv(got));
  first.close();
  for (int i = 0; i < 100 && r.server.active_connections() != 0; ++i) {
    std::this_thread::sleep_for(10ms);
  }
  Client<PlainSession> third("127.0.0.1", r.port(), opts());
  CHECK(third.recv(got));
  CHECK(got == "done");
}

TEST(AcceptOne) {
  Server<EncryptedSession<PlainSession>> server(0, opts(), "127.0.0.1");
  std::string got;
  std::thread t([&] {
    auto s = server.accept_one();
    if (s) {
      s->recv(got);
      s->send(uint64_t(got.size()));
    }
  });
  Client<EncryptedSession<PlainSession>> c("127.0.0.1", server.port(), opts());
  uint64_t n = 0;
  CHECK(c.send(std::string("accept one")));
  CHECK(c.recv(n));
  t.join();
  CHECK(got == "accept one");
  CHECK(n == 10);
}

TEST(AcceptOneReturnsAfterStop) {
  Server<PlainSession> server(0, opts(), "127.0.0.1");
  std::thread stopper([&] {
    std::this_thread::sleep_for(100ms);
    server.stop();
  });
  CHECK(!server.accept_one().has_value());
  stopper.join();
}

TEST(HostnamesAndIpv6) {
  {
    Server<PlainSession> server(0, opts()); // all interfaces
    std::thread t([&] {
      auto s = server.accept_one();
      if (s) s->send(std::string("hi"));
    });
    Client<PlainSession> c("localhost", server.port(), opts());
    std::string got;
    CHECK(c.recv(got));
    CHECK(got == "hi");
    t.join();
  }
  try {
    Server<PlainSession> server(0, opts(), "::1");
    std::thread t([&] {
      auto s = server.accept_one();
      if (s) s->send(std::string("v6"));
    });
    Client<PlainSession> c("::1", server.port(), opts());
    std::string got;
    CHECK(c.recv(got));
    CHECK(got == "v6");
    t.join();
  } catch (const NetworkError &) {
    std::printf("  (IPv6 loopback unavailable, skipped)\n");
  }
}

TEST(ConnectErrorsThrow) {
  uint16_t closed_port;
  {
    Server<PlainSession> s(0, opts(), "127.0.0.1");
    closed_port = s.port();
  }
  bool threw = false;
  try {
    Client<PlainSession> c("127.0.0.1", closed_port, opts());
  } catch (const NetworkError &) {
    threw = true;
  }
  CHECK(threw);

  threw = false;
  try {
    Client<PlainSession> c("no-such-host.invalid", 80, opts());
  } catch (const NetworkError &) {
    threw = true;
  }
  CHECK(threw);
}

TEST_MAIN()
