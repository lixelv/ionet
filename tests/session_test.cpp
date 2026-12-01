#include "ionet/ionet.hpp"
#include "test.hpp"

#include <chrono>
#include <thread>

using namespace ionet;
using namespace std::chrono_literals;

using Plain = PlainSession;
using Enc = EncryptedSession<PlainSession>;
using Zip = CompressedSession<PlainSession>;
using EncZip = EncryptedSession<CompressedSession<PlainSession>>;
using ZipEnc = CompressedSession<EncryptedSession<PlainSession>>;
using EncEnc = EncryptedSession<EncryptedSession<PlainSession>>;
using Lz = LzSession<PlainSession>;
using Def = DeflateSession<PlainSession>;
using EncLz = EncryptedSession<LzSession<PlainSession>>;
using EncDef = EncryptedSession<DeflateSession<PlainSession>>;
using ZipLz = CompressedSession<LzSession<PlainSession>>;

static std::pair<Socket, Socket> socket_pair() {
  int fds[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
    throw std::runtime_error("socketpair failed");
  }
  return {Socket(fds[0]), Socket(fds[1])};
}

static Options test_options() {
  Options o;
  o.handshake_timeout = 5s;
  o.io_timeout = 5s;
  return o;
}

/// Two connected sessions after a handshake (a = initiator, b = responder).
template <typename A, typename B = A> struct Pair {
  A a;
  B b;
  bool ok_a = false;
  bool ok_b = false;

  explicit Pair(Options o = test_options())
      : Pair(socket_pair(), o) {}

  Pair(std::pair<Socket, Socket> s, Options o)
      : a(std::move(s.first), o), b(std::move(s.second), o) {
    std::thread t([&] { ok_a = a.handshake_initiator(); });
    ok_b = b.handshake_responder();
    t.join();
  }
};

struct Message {
  std::string text;
  uint64_t id = 0;
  std::vector<int32_t> values;
  SERIALIZABLE(text, id, values)
  bool operator==(const Message &) const = default;
};

template <typename S> static void exchange_messages(const char *name) {
  Pair<S> p;
  CHECK(p.ok_a && p.ok_b);
  if (!(p.ok_a && p.ok_b)) {
    std::printf("  handshake failed for %s\n", name);
    return;
  }
  for (int i = 0; i < 20; ++i) {
    Message m{"message #" + std::to_string(i) + std::string(size_t(i) * 50, 'x'),
              uint64_t(i), {i, -i, i * i}};
    Message got;
    CHECK(p.a.send(m));
    CHECK(p.b.recv(got));
    CHECK(got == m);
    uint64_t reply = 0;
    CHECK(p.b.send(uint64_t(got.text.size())));
    CHECK(p.a.recv(reply));
    CHECK(reply == m.text.size());
  }
  std::vector<uint8_t> empty, got = {1};
  CHECK(p.a.send(empty));
  CHECK(p.b.recv(got));
  CHECK(got.empty());
}

TEST(AllStacksExchangeMessages) {
  exchange_messages<Plain>("Plain");
  exchange_messages<Enc>("Encrypted<Plain>");
  exchange_messages<Zip>("Compressed<Plain>");
  exchange_messages<EncZip>("Encrypted<Compressed<Plain>>");
  exchange_messages<ZipEnc>("Compressed<Encrypted<Plain>>");
  exchange_messages<EncEnc>("Encrypted<Encrypted<Plain>>");
  exchange_messages<Lz>("Lz<Plain>");
  exchange_messages<Def>("Deflate<Plain>");
  exchange_messages<EncLz>("Encrypted<Lz<Plain>>");
  exchange_messages<EncDef>("Encrypted<Deflate<Plain>>");
  exchange_messages<ZipLz>("Compressed<Lz<Plain>>");
}

TEST(StackNames) {
  auto [x, y] = socket_pair();
  EncZip s(std::move(x));
  CHECK(s.stack_name() == "Encrypted<Compressed<Plain>>");
  CommonSession &base = s;
  CHECK(base.stack_name() == "Encrypted<Compressed<Plain>>");
  CHECK(ZipEnc(std::move(y)).stack_name() == "Compressed<Encrypted<Plain>>");
  auto [u, v] = socket_pair();
  CHECK(EncLz(std::move(u)).stack_name() == "Encrypted<Lz<Plain>>");
  CHECK(EncDef(std::move(v)).stack_name() == "Encrypted<Deflate<Plain>>");
}

TEST(CompressionLayersAreNotInterchangeable) {
  Pair<Lz, Def> p;
  CHECK(!p.ok_a);
  CHECK(!p.ok_b);
  CHECK(p.a.error() == Error::Protocol);
}

TEST(SessionsWorkThroughBaseReference) {
  Pair<EncZip, EncZip> p;
  CHECK(p.ok_a && p.ok_b);
  CommonSession &a = p.a;
  CommonSession &b = p.b;
  std::string got;
  CHECK(a.send(std::string("via base")));
  CHECK(b.recv(got));
  CHECK(got == "via base");
}

TEST(StackMismatchIsRejected) {
  {
    Pair<Plain, Enc> p; // no silent downgrade to plain
    CHECK(!p.ok_a);
    CHECK(!p.ok_b);
    CHECK(p.a.error() == Error::Protocol);
    CHECK(p.b.error() == Error::Protocol);
    CHECK(!p.a.is_open());
  }
  {
    Pair<EncZip, ZipEnc> p; // same layers, different order
    CHECK(!p.ok_a && !p.ok_b);
  }
}

TEST(CompressionHappensBeforeEncryption) {
  std::string text;
  for (int i = 0; i < 200; ++i) {
    text += "compressible text, compressible text. ";
  }
  auto payload = test::str(text);

  Pair<EncZip> good;
  Bytes a = payload;
  CHECK(good.a.layer_encode(a) == Error::None);
  CHECK(a.size() < payload.size() / 2); // compressed, then 16-byte tag

  Pair<ZipEnc> bad;
  Bytes b = payload;
  CHECK(bad.a.layer_encode(b) == Error::None);
  CHECK(b.size() > payload.size()); // ciphertext does not compress

  Pair<Enc> enc;
  Bytes c = payload;
  CHECK(enc.a.layer_encode(c) == Error::None);
  CHECK(c.size() == payload.size() + 16);
  CHECK(std::search(c.begin(), c.end(), payload.begin(), payload.begin() + 20) ==
        c.end()); // plaintext does not appear on the wire
}

TEST(TamperedFrameIsDetected) {
  Pair<Enc> p;
  CHECK(p.ok_a && p.ok_b);
  Bytes frame = test::str("transfer 100 to alice");
  CHECK(p.a.layer_encode(frame) == Error::None);
  frame[3] ^= 0x01;
  CHECK(detail::write_frame(p.a.socket(), frame));
  std::string got;
  CHECK(!p.b.recv(got));
  CHECK(p.b.error() == Error::Integrity);
  CHECK(!p.b.is_open()); // a desynchronised stream is closed
}

TEST(ReplayedAndReorderedFramesAreDetected) {
  Pair<Enc> p;
  CHECK(p.ok_a && p.ok_b);
  Bytes f1 = test::str("first"), f2 = test::str("second");
  CHECK(p.a.layer_encode(f1) == Error::None);
  CHECK(p.a.layer_encode(f2) == Error::None);

  Bytes copy = f2;
  CHECK(p.b.layer_decode(copy) == Error::Integrity); // out of order
  copy = f1;
  CHECK(p.b.layer_decode(copy) == Error::None);
  CHECK(copy == test::str("first"));
  copy = f1;
  CHECK(p.b.layer_decode(copy) == Error::Integrity); // replay
  copy = f2;
  CHECK(p.b.layer_decode(copy) == Error::None);
  Bytes shorty = {1, 2, 3};
  CHECK(p.b.layer_decode(shorty) == Error::Integrity); // shorter than a tag
}

TEST(DirectionsUseDifferentKeys) {
  Pair<Enc> p;
  Bytes f = test::str("reflect me");
  CHECK(p.a.layer_encode(f) == Error::None);
  CHECK(p.a.layer_decode(f) == Error::Integrity); // reflected back to sender
}

static void write_hello(Socket &s, const std::string &stack) {
  std::string hello = "IONET2:" + stack;
  detail::write_frame(s, ByteView(reinterpret_cast<const uint8_t *>(hello.data()),
                                  hello.size()));
}

TEST(LowOrderPublicKeysAreRejected) {
  // v1 accepted the neutral point and derived an all-zero key.
  const std::vector<std::vector<uint8_t>> bad = {
      std::vector<uint8_t>(32, 0),
      test::hex("0100000000000000000000000000000000000000000000000000000000000000"),
      test::hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
      test::hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
  };
  for (const auto &key : bad) {
    auto [x, y] = socket_pair();
    Enc server(std::move(y), test_options());
    std::thread attacker([&, s = std::move(x)]() mutable {
      write_hello(s, "Encrypted<Plain>");
      detail::write_frame(s, key);
      Bytes sink;
      while (detail::read_frame(s, sink, 1 << 16) == detail::ReadResult::Ok) {
      }
    });
    CHECK(!server.handshake_responder());
    CHECK(server.error() == Error::Protocol);
    attacker.join();
  }
}

TEST(BadKeyConfirmationIsRejected) {
  auto [x, y] = socket_pair();
  Enc server(std::move(y), test_options());
  std::thread attacker([&, s = std::move(x)]() mutable {
    write_hello(s, "Encrypted<Plain>");
    auto kp = crypto::KeyPair::generate();
    detail::write_frame(s, kp.public_key);
    detail::write_frame(s, std::vector<uint8_t>(16, 0xab)); // forged tag
    Bytes sink;
    while (detail::read_frame(s, sink, 1 << 16) == detail::ReadResult::Ok) {
    }
  });
  CHECK(!server.handshake_responder());
  CHECK(server.error() == Error::Integrity);
  attacker.join();
}

TEST(OversizedFrameIsRefusedWithoutAllocating) {
  Pair<Plain> p;
  CHECK(p.ok_a && p.ok_b);
  uint8_t hdr[4] = {0xff, 0xff, 0xff, 0xff}; // announces 4 GiB
  CHECK(p.a.socket().send_all(hdr, 4));
  std::string got;
  CHECK(!p.b.recv(got));
  CHECK(p.b.error() == Error::FrameTooLarge);
  CHECK(!p.b.is_open());
}

TEST(SendAboveLimitFailsLocally) {
  Options o = test_options();
  o.max_frame_size = 1000;
  Pair<Plain> p(o);
  CHECK(!p.a.send(std::string(2000, 'x')));
  CHECK(p.a.error() == Error::FrameTooLarge);
  CHECK(p.a.is_open()); // nothing was sent, the connection is still fine
  std::string got;
  CHECK(p.a.send(std::string("small")));
  CHECK(p.b.recv(got));
  CHECK(got == "small");
}

TEST(DecompressionBombIsRefused) {
  Options o = test_options();
  o.max_frame_size = 20000;
  Pair<Zip> p(o);
  CHECK(p.ok_a && p.ok_b);
  // 150 KB of zeros packs to ~19 KB: fits on the wire, must not be unpacked.
  auto bomb = huffman::compress(std::vector<uint8_t>(150000, 0));
  CHECK(bomb.size() < 20000);
  // Write from another thread: the frame is larger than the socket buffer on
  // some systems (8 KiB for AF_UNIX on macOS).
  std::thread writer([&] { detail::write_frame(p.a.socket(), bomb); });
  Bytes got;
  CHECK(!p.b.recv_frame(got));
  CHECK(p.b.error() == Error::Protocol);
  writer.join();
}

/// Sends a frame that decompresses to 150 KB through a 20 KB limit.
template <typename S> static void refuses_bomb(const Bytes &bomb) {
  Options o = test_options();
  o.max_frame_size = 20000;
  Pair<S> p(o);
  CHECK(p.ok_a && p.ok_b);
  CHECK(bomb.size() < 20000);
  std::thread writer([&] { detail::write_frame(p.a.socket(), bomb); });
  Bytes got;
  CHECK(!p.b.recv_frame(got));
  CHECK(p.b.error() == Error::Protocol);
  writer.join();
}

TEST(LzAndDeflateBombsAreRefused) {
  std::vector<uint8_t> zeros(150000, 0);
  refuses_bomb<Lz>(lz4::compress(zeros));
  refuses_bomb<Def>(deflate::compress(zeros));
}

TEST(WrongTypeKeepsConnectionOpen) {
  Pair<EncZip> p;
  CHECK(p.ok_a && p.ok_b);
  CHECK(p.a.send(std::string("not a number")));
  uint32_t n = 0;
  CHECK(!p.b.recv(n));
  CHECK(p.b.error() == Error::Deserialize);
  CHECK(p.b.is_open());
  CHECK(p.a.send(uint32_t{7}));
  CHECK(p.b.recv(n));
  CHECK(n == 7);
}

TEST(HandshakeTimesOutOnSilentPeer) {
  auto [x, y] = socket_pair();
  Options o;
  o.handshake_timeout = 200ms;
  Enc server(std::move(y), o);
  auto start = std::chrono::steady_clock::now();
  CHECK(!server.handshake_responder());
  auto took = std::chrono::steady_clock::now() - start;
  CHECK(server.error() == Error::Closed);
  CHECK(took < 3s);
}

TEST(ClosedPeerIsReported) {
  Pair<Enc> p;
  p.a.close();
  std::string got;
  CHECK(!p.b.recv(got));
  CHECK(p.b.error() == Error::Closed);
  CHECK(!p.a.send(std::string("after close")));
  CHECK(p.a.error() == Error::Closed);
}

TEST(SendBeforeHandshakeFails) {
  auto [x, y] = socket_pair();
  Enc s(std::move(x));
  CHECK(!s.send(std::string("too early")));
}

TEST(SessionsAreMovable) {
  Pair<EncZip> p;
  EncZip moved = std::move(p.a);
  std::string got;
  CHECK(moved.send(std::string("moved")));
  CHECK(p.b.recv(got));
  CHECK(got == "moved");
}

TEST(FullDuplexFromTwoThreads) {
  Pair<EncZip> p;
  CHECK(p.ok_a && p.ok_b);
  const int n = 300;
  bool a_ok = true, b_ok = true;
  // a sends while b sends; each side receives on another thread.
  std::thread a_send([&] {
    for (int i = 0; i < n; ++i) a_ok &= p.a.send(int32_t(i));
  });
  std::thread b_send([&] {
    for (int i = 0; i < n; ++i) b_ok &= p.b.send(int32_t(-i));
  });
  bool a_recv_ok = true, b_recv_ok = true;
  std::thread a_recv([&] {
    for (int i = 0; i < n; ++i) {
      int32_t v = 1;
      a_recv_ok &= p.a.recv(v) && v == -i;
    }
  });
  for (int i = 0; i < n; ++i) {
    int32_t v = -1;
    b_recv_ok &= p.b.recv(v) && v == i;
  }
  a_send.join();
  b_send.join();
  a_recv.join();
  CHECK(a_ok && b_ok && a_recv_ok && b_recv_ok);
}

TEST(SocketIsClosedByDestructor) {
  auto [x, y] = socket_pair();
  int fd = x.fd();
  {
    Plain s(std::move(x));
    CHECK(s.socket().fd() == fd);
  }
  CHECK(::fcntl(fd, F_GETFD) == -1); // descriptor released
  uint8_t b;
  CHECK(!y.recv_all(&b, 1)); // peer sees EOF
}

TEST(SendToClosedPeerDoesNotRaiseSigpipe) {
  auto [x, y] = socket_pair();
  y.close();
  std::vector<uint8_t> data(1 << 20, 1);
  CHECK(!x.send_all(data.data(), data.size())); // process would die in v1
}

TEST(FailureKeepsDescriptorOpen) {
  auto [x, y] = socket_pair();
  Plain s(std::move(x));
  int fd = s.socket().fd();
  y.close();
  std::string got;
  CHECK(!s.recv(got));
  CHECK(s.error() == Error::Closed);
  CHECK(!s.is_open());
  CHECK(s.socket().fd() == fd); // not closed, so it cannot be reused
  CHECK(::fcntl(fd, F_GETFD) != -1);
  s.close();
  s.close();
  CHECK(s.socket().fd() == fd);
}

TEST(DuplexPeerDisconnectMidStream) {
  for (int round = 0; round < 20; ++round) {
    auto [x, y] = socket_pair();
    Plain a(std::move(x));
    Plain b(std::move(y));
    std::atomic<bool> stop{false};
    std::thread a_send([&] {
      int32_t v = 0;
      while (!stop && a.send(v++)) {
      }
    });
    std::thread a_recv([&] {
      int32_t v;
      while (a.recv(v)) {
      }
    });
    std::thread b_send([&] {
      int32_t v = 0;
      while (b.send(v++)) {
      }
    });
    std::thread b_recv([&] {
      int32_t v;
      for (int i = 0; i < 200 && b.recv(v); ++i) {
      }
      b.close(); // peer disconnects mid-stream
    });
    b_recv.join();
    b_send.join();
    a_send.join();
    a_recv.join();
    stop = true;
    CHECK(!a.is_open());
  }
}

TEST_MAIN()
