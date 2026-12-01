# ionet

A header-only C++23 library for TCP applications: typed binary messages,
optional compression (Huffman, LZ4 or DEFLATE) and authenticated encryption,
stacked like
decorators. No dependencies besides POSIX sockets and the standard library.

```cpp
#include <ionet/ionet.hpp>

using Session = ionet::EncryptedSession<ionet::CompressedSession<ionet::PlainSession>>;

struct Chat {
  std::string author, text;
  SERIALIZABLE(author, text)
};

// server
ionet::Server<Session> server(8080);
server.listen_loop([](Session &s) {
  Chat msg;
  while (s.recv(msg)) s.send(msg);
});

// client
ionet::Client<Session> client("example.com", 8080);
client.send(Chat{"me", "hello"});
```

## Features

- **Header-only**, `find_package(ionet)` or `add_subdirectory` support
- **Session layers** composed through templates: plain, compressed, encrypted,
  in any order you choose; both peers must agree on the exact stack
- **Encryption**: X25519 key exchange, HKDF-SHA256, ChaCha20-Poly1305. All
  primitives are implemented in the library and checked against RFC test
  vectors
- **Compression**, per frame, three independent layers:
  - `CompressedSession`: canonical Huffman coding, raw fallback when it does
    not help
  - `LzSession`: LZ4 block format, very fast, finds repeated fragments
  - `DeflateSession`: DEFLATE (RFC 1951), best ratio, interoperable with
    zlib
- **Serialization**: arithmetic types, enums, `string`, `vector`, `array`,
  `set`, `map`, `optional`, `pair`, `tuple`, `variant` and your own structs via
  `SERIALIZABLE(...)`. Little-endian on the wire on every platform
- **Server**: thread per connection, connection limit, handshake timeout,
  graceful `stop()`
- **RAII** sockets: descriptors are closed when the session goes away

## Requirements

| Component | Minimum |
|-----------|---------|
| C++ standard | C++23 |
| Compiler | GCC 13, Clang 16, AppleClang 15 |
| CMake | 3.20 |
| OS | Linux, macOS (POSIX sockets) |

## Build and test

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CMake options (only when ionet is the top-level project):

| Option | Default | Meaning |
|--------|---------|---------|
| `IONET_BUILD_TESTS` | `ON` | build the test suite |
| `IONET_BUILD_EXAMPLES` | `OFF` | build `example_server` and `example_client` |
| `IONET_WERROR` | `OFF` | treat warnings as errors |
| `IONET_SANITIZE` | empty | e.g. `address,undefined` or `thread` |

### Using it in your project

```cmake
# installed: cmake --install build --prefix /some/prefix
find_package(ionet 2 REQUIRED)
target_link_libraries(app PRIVATE ionet::ionet)

# or vendored
add_subdirectory(third_party/ionet)
target_link_libraries(app PRIVATE ionet::ionet)
```

### Examples

```bash
cmake -B build -DIONET_BUILD_EXAMPLES=ON && cmake --build build
./build/example_server              # port 8002
./build/example_client [host]       # sends stdin lines
```

## Session layers

Every session type derives from the abstract `ionet::CommonSession`.
`PlainSession` is the only layer that is not a template: it owns the socket
and sits next to your application. Every other layer takes the session it
wraps as a template argument and sits closer to the network:

```
your data → PlainSession → CompressedSession → EncryptedSession → TCP
            EncryptedSession<CompressedSession<PlainSession>>
```

So `EncryptedSession<CompressedSession<PlainSession>>` compresses first and
then encrypts, which is the order you want: ciphertext does not compress.

| Type | What it does |
|------|--------------|
| `PlainSession` | length-prefixed frames, no transformation |
| `CompressedSession<S>` | Huffman-compresses each frame of `S` |
| `LzSession<S>` | LZ4-compresses each frame of `S` |
| `DeflateSession<S>` | DEFLATE-compresses each frame of `S` |
| `EncryptedSession<S>` | encrypts and authenticates each frame of `S` |

### Choosing a compression layer

| Layer | Ratio | Speed | Good for |
|-------|-------|-------|----------|
| `CompressedSession` | low | fast | skewed byte frequencies, no repeats |
| `LzSession` | medium | fastest | repetitive data where CPU matters most |
| `DeflateSession` | high | slower | text, JSON, anything where bytes matter |

Measured on 3.5 MB of JSON and C++ source (one core, `-O2`): `LzSession`
packs to 31% at about 450 MB/s and unpacks at about 1 GB/s, `DeflateSession`
packs to 20% (same as zlib level 6) at about 40 MB/s and unpacks at about
200 MB/s. Layers can be stacked, e.g. `CompressedSession<LzSession<...>>`.

The handshake starts with both peers sending the protocol version and the
stack name (`"Encrypted<Compressed<Plain>>"`). Any difference closes the
connection, so a server never silently falls back to plain text.

All sessions share one interface, so code can work with `CommonSession &`:

```cpp
void greet(ionet::CommonSession &s) { s.send(std::string("hi")); }
```

### Writing your own layer

Derive from `CommonSession`, hold the inner session by value and implement
the hooks. Call the inner layer first when encoding and last when decoding:

```cpp
template <ionet::Session Inner>
class XorSession : public ionet::CommonSession {
public:
  explicit XorSession(ionet::Socket s, ionet::Options o = {}) : inner_(std::move(s), o) {}

  ionet::Socket &socket() override { return inner_.socket(); }
  const ionet::Options &options() const override { return inner_.options(); }
  std::string stack_name() const override { return "Xor<" + inner_.stack_name() + ">"; }

  ionet::Error layer_handshake(ionet::Role r) override { return inner_.layer_handshake(r); }
  ionet::Error layer_encode(ionet::Bytes &d) override {
    if (auto e = inner_.layer_encode(d); e != ionet::Error::None) return e;
    for (auto &b : d) b ^= 0x5a;
    return ionet::Error::None;
  }
  ionet::Error layer_decode(ionet::Bytes &d) override {
    for (auto &b : d) b ^= 0x5a;
    return inner_.layer_decode(d);
  }

private:
  Inner inner_;
};
```

## API

### Client

```cpp
ionet::Options opts;
opts.io_timeout = std::chrono::seconds(30);

// Resolves names, IPv4 and IPv6. Throws NetworkError or HandshakeError.
ionet::Client<Session> client("localhost", 8080, opts);
client.send(value);          // false on failure, see client.error()
client.recv(value);
client.session();            // the underlying Session
```

### Server

```cpp
// port 0 picks a free port; empty host = all interfaces (IPv6 dual-stack)
ionet::Server<Session> server(8080, opts, /*host=*/"", /*max_connections=*/1024);
server.port();

// one connection, handshake in the calling thread
std::optional<Session> s = server.accept_one();

// thread per connection until stop(); returns once every handler is done
server.listen_loop([](Session &s) { /* ... */ });

server.stop();               // thread-safe; unblocks accept and handlers
```

A handler that throws only loses its own connection. Connections over
`max_connections` are closed right away.

### Sessions

| Method | Description |
|--------|-------------|
| `send(const T&)` / `recv(T&)` | typed message, one frame each |
| `send_frame(ByteView)` / `recv_frame(Bytes&)` | raw bytes |
| `handshake_initiator()` / `handshake_responder()` | done for you by Client/Server |
| `error()` | why the last call failed (`ionet::Error`) |
| `is_open()`, `close()` | connection state |

`ionet::Error` values: `Closed` (EOF, I/O error, timeout), `FrameTooLarge`,
`Integrity` (tampered data), `Protocol` (handshake or stack mismatch,
malformed layer data), `Deserialize` (frame does not match the type). After
any error except `Deserialize` the connection is closed.

A session may be used by one sending thread and one receiving thread at the
same time. Several threads sending at once need a lock.

### Options

| Field | Default | Meaning |
|-------|---------|---------|
| `max_frame_size` | 16 MiB | largest frame accepted, also after decompression |
| `handshake_timeout` | 10 s | send/receive timeout during the handshake |
| `io_timeout` | 0 (none) | send/receive timeout after the handshake |
| `connect_timeout` | 10 s | TCP connect timeout (client) |

### Serialization

```cpp
struct Point { float x, y; SERIALIZABLE(x, y) };

ionet::Bytes b = ionet::serialize(Point{1, 2});
Point p;
ionet::deserialize(b, p);    // throws ionet::SerializationError
```

Fields listed in `SERIALIZABLE(...)` are written in order. Nested types work
automatically. Decoding is strict: truncated data, trailing bytes, invalid
`bool` or variant index and element counts larger than the frame are
rejected without allocating.

## Wire format

- Frame: `u32` little-endian length, then the bytes. Frames over
  `max_frame_size` (plus a small allowance for layer overhead) close the
  connection before anything is allocated.
- Handshake: each side sends `"IONET2:" + stack name`, then every layer runs
  its own handshake from the innermost outwards.
- Collection sizes and variant indices are `u32`, numbers are little-endian,
  floats are IEEE 754, `bool` is one byte (0 or 1).
- Compressed frame: mode byte (`0` stored, `1` Huffman); Huffman frames carry
  the original size and the code lengths, then the bit stream.
- Lz frame: mode byte (`0` stored, `1` LZ4), then for LZ4 the original size
  (`u32`) and a standard LZ4 block.
- Deflate frame: a raw DEFLATE stream (RFC 1951, no zlib/gzip header). zlib
  reads it with `windowBits = -15`.
- Encrypted frame: ChaCha20-Poly1305 ciphertext followed by the 16-byte tag.

## Security

`EncryptedSession` handshake:

1. Both sides send a fresh X25519 public key.
2. The shared secret is rejected if it is all zeros (low-order point).
3. HKDF-SHA256, salted with a hash of the protocol name, the stack name and
   both public keys, derives one key per direction.
4. Each side sends an empty authenticated frame to prove it holds the keys.

Every frame then uses ChaCha20-Poly1305 with a 64-bit counter as nonce, so
modified, replayed, reordered or dropped frames are detected and the
connection is closed. Field arithmetic is constant-time.

Limits you should know about:

- **No peer authentication.** The keys are ephemeral and nobody's identity is
  checked, so an active man-in-the-middle can run a separate handshake with
  each side. The encryption protects against eavesdropping and tampering by
  a passive observer, not against an attacker who controls the network.
  Authenticate peers at the application level if that matters.
- **Compression leaks length.** Compressing secrets together with data an
  attacker controls can reveal the secrets through frame sizes (CRIME,
  BREACH). Leave out the compression layers for such traffic.
- The cryptography has not been audited.

## Upgrading from 1.x

2.0 is a breaking release:

- Everything lives in `namespace ionet`; include `<ionet/ionet.hpp>`.
- `Client` and `Server` are templates over the session stack. The runtime
  `SessionHeaders` negotiation and `std::variant`-based `CommonSession` are
  gone; `CommonSession` is now the abstract base class.
- The old Ed25519/ChaCha20 scheme is replaced by X25519 + HKDF +
  ChaCha20-Poly1305. 1.x and 2.x peers cannot talk to each other.
- Collection sizes are `u32` instead of `u64`; the wire format is
  little-endian on every host.
- `close(sess.get_fd())` is no longer needed: sockets close themselves.

## License

MIT, see [LICENSE](LICENSE).
