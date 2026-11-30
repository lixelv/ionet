#include "ionet/crypto/aead.hpp"
#include "ionet/crypto/chacha20.hpp"
#include "ionet/crypto/poly1305.hpp"
#include "ionet/crypto/sha256.hpp"
#include "ionet/crypto/x25519.hpp"
#include "test.hpp"

#include <cstring>

using namespace ionet::crypto;
using test::bytes;
using test::hex;
using test::str;

// ---- SHA-256 (FIPS 180-4 examples) -------------------------------------------

TEST(Sha256Vectors) {
  CHECK(bytes(Sha256::hash(str(""))) ==
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
  CHECK(bytes(Sha256::hash(str("abc"))) ==
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  CHECK(bytes(Sha256::hash(str(
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))) ==
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST(Sha256MillionA) {
  Sha256 h;
  std::vector<uint8_t> chunk(1000, 'a');
  for (int i = 0; i < 1000; ++i) {
    h.update(chunk);
  }
  CHECK(bytes(h.finish()) ==
        hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

TEST(Sha256Incremental) {
  auto msg = str("The quick brown fox jumps over the lazy dog, repeatedly!!");
  for (size_t split = 0; split <= msg.size(); ++split) {
    Sha256 h;
    h.update({msg.data(), split});
    h.update({msg.data() + split, msg.size() - split});
    if (h.finish() != Sha256::hash(msg)) {
      CHECK(false);
      return;
    }
  }
  CHECK(true);
}

// ---- HMAC (RFC 4231) and HKDF (RFC 5869) --------------------------------------

TEST(HmacRfc4231) {
  // Test case 1
  CHECK(bytes(HmacSha256::mac(std::vector<uint8_t>(20, 0x0b), str("Hi There"))) ==
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
  // Test case 2
  CHECK(bytes(HmacSha256::mac(str("Jefe"),
                              str("what do ya want for nothing?"))) ==
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
  // Test case 6: key longer than the block size
  CHECK(bytes(HmacSha256::mac(
            std::vector<uint8_t>(131, 0xaa),
            str("Test Using Larger Than Block-Size Key - Hash Key First"))) ==
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
}

TEST(HkdfRfc5869) {
  // Test case 1
  auto ikm = std::vector<uint8_t>(22, 0x0b);
  auto salt = hex("000102030405060708090a0b0c");
  auto info = hex("f0f1f2f3f4f5f6f7f8f9");
  auto prk = hkdf_extract(salt, ikm);
  CHECK(bytes(prk) ==
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
  std::vector<uint8_t> okm(42);
  hkdf_expand(prk, info, okm);
  CHECK(okm == hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                   "34007208d5b887185865"));
}

// ---- ChaCha20, Poly1305, AEAD (RFC 8439) --------------------------------------

static std::array<uint8_t, 32> key32(const std::vector<uint8_t> &v) {
  std::array<uint8_t, 32> k{};
  std::memcpy(k.data(), v.data(), 32);
  return k;
}

static std::array<uint8_t, 12> nonce12(const std::vector<uint8_t> &v) {
  std::array<uint8_t, 12> n{};
  std::memcpy(n.data(), v.data(), 12);
  return n;
}

TEST(ChaCha20BlockRfc8439) {
  // Section 2.3.2
  auto key = key32(hex("000102030405060708090a0b0c0d0e0f"
                       "101112131415161718191a1b1c1d1e1f"));
  auto nonce = nonce12(hex("000000090000004a00000000"));
  ChaCha20 c(key, nonce, 1);
  uint8_t out[64];
  c.block(out);
  CHECK(bytes(out) ==
        hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"));
}

static const char *sunscreen =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one "
    "tip for the future, sunscreen would be it.";

TEST(ChaCha20EncryptRfc8439) {
  // Section 2.4.2
  auto key = key32(hex("000102030405060708090a0b0c0d0e0f"
                       "101112131415161718191a1b1c1d1e1f"));
  auto nonce = nonce12(hex("000000000000004a00000000"));
  auto data = str(sunscreen);
  ChaCha20(key, nonce, 1).crypt(data);
  CHECK(data ==
        hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d"));
  ChaCha20(key, nonce, 1).crypt(data);
  CHECK(data == str(sunscreen));
}

TEST(ChaCha20Streaming) {
  // Encrypting in odd-sized pieces equals encrypting at once.
  std::array<uint8_t, 32> key{};
  key[0] = 7;
  std::array<uint8_t, 12> nonce{};
  std::vector<uint8_t> a(1000, 0x5a), b = a;
  ChaCha20(key, nonce, 3).crypt(a);
  ChaCha20 c(key, nonce, 3);
  for (size_t pos = 0, step = 1; pos < b.size(); pos += step, step = step * 3 % 97 + 1) {
    size_t n = std::min(step, b.size() - pos);
    c.crypt({b.data() + pos, n});
  }
  CHECK(a == b);
}

TEST(Poly1305Rfc8439) {
  // Section 2.5.2
  auto key = key32(hex("85d6be7857556d337f4452fe42d506a8"
                       "0103808afb0db2fd4abff6af4149f51b"));
  Poly1305 mac(key);
  mac.update(str("Cryptographic Forum Research Group"));
  CHECK(bytes(mac.finish()) == hex("a8061dc1305136c6c22b8baf0c0127a9"));
}

TEST(Poly1305EdgeCases) {
  // RFC 8439 appendix A.3, test vectors #2 and #11 (h needs final reduction).
  std::array<uint8_t, 32> k1{};
  auto k1v = hex("0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e");
  std::memcpy(k1.data(), k1v.data(), 32);
  std::string ietf =
      "Any submission to the IETF intended by the Contributor for publication "
      "as all or part of an IETF Internet-Draft or RFC and any statement made "
      "within the context of an IETF activity is considered an \"IETF "
      "Contribution\". Such statements include oral statements in IETF "
      "sessions, as well as written and electronic communications made at any "
      "time or place, which are addressed to";
  Poly1305 m1(k1);
  m1.update(str(ietf));
  CHECK(bytes(m1.finish()) == hex("36e5f6b5c5e06070f0efca96227a863e"));

  std::array<uint8_t, 32> k2{};
  k2[0] = 2;
  Poly1305 m2(k2);
  m2.update(hex("ffffffffffffffffffffffffffffffff"));
  CHECK(bytes(m2.finish()) == hex("03000000000000000000000000000000"));
}

TEST(AeadRfc8439) {
  // Section 2.8.2
  auto key = key32(hex("808182838485868788898a8b8c8d8e8f"
                       "909192939495969798999a9b9c9d9e9f"));
  auto nonce = nonce12(hex("070000004041424344454647"));
  auto ad = hex("50515253c0c1c2c3c4c5c6c7");
  auto data = str(sunscreen);
  auto tag = aead_seal(key, nonce, ad, data);
  CHECK(data ==
        hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"));
  CHECK(bytes(tag) == hex("1ae10b594f09e26a7e902ecbd0600691"));

  auto ct = data;
  CHECK(aead_open(key, nonce, ad, data, tag));
  CHECK(data == str(sunscreen));

  // Any modification is rejected and the buffer is left as ciphertext.
  auto bad = ct;
  bad[10] ^= 1;
  CHECK(!aead_open(key, nonce, ad, bad, tag));
  bad = ct;
  auto bad_ad = ad;
  bad_ad[0] ^= 1;
  CHECK(!aead_open(key, nonce, bad_ad, bad, tag));
  CHECK(bad == ct);
  auto bad_tag = tag;
  bad_tag[15] ^= 0x80;
  CHECK(!aead_open(key, nonce, ad, bad, bad_tag));
}

// ---- X25519 (RFC 7748) ----------------------------------------------------------

static PublicKey pk(const std::string &h) {
  PublicKey k;
  auto v = hex(h);
  std::memcpy(k.data(), v.data(), 32);
  return k;
}

static PrivateKey sk(const std::string &h) {
  PrivateKey k;
  auto v = hex(h);
  std::memcpy(k.data(), v.data(), 32);
  return k;
}

TEST(X25519Rfc7748Vectors) {
  // Section 5.2
  uint8_t out[32];
  x25519_raw(out,
             sk("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4").data(),
             pk("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c").data());
  CHECK(bytes(out) ==
        hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));

  x25519_raw(out,
             sk("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d").data(),
             pk("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493").data());
  CHECK(bytes(out) ==
        hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));
}

TEST(X25519Iterated) {
  // Section 5.2: k = u = 9, then k, u = X25519(k, u), k.
  uint8_t k[32] = {9}, u[32] = {9}, r[32];
  for (int i = 1; i <= 1000; ++i) {
    x25519_raw(r, k, u);
    std::memcpy(u, k, 32);
    std::memcpy(k, r, 32);
    if (i == 1) {
      CHECK(bytes(k) == hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
    }
  }
  CHECK(bytes(k) == hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
}

TEST(X25519DiffieHellmanRfc7748) {
  // Section 6.1
  auto alice = KeyPair::from_private(
      sk("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
  auto bob = KeyPair::from_private(
      sk("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
  CHECK(bytes(alice.public_key) ==
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  CHECK(bytes(bob.public_key) ==
        hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
  auto s1 = x25519(alice.private_key, bob.public_key);
  auto s2 = x25519(bob.private_key, alice.public_key);
  CHECK(s1 && s2);
  CHECK(bytes(s1->bytes) ==
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
  CHECK(s1->bytes == s2->bytes);
}

TEST(X25519RejectsLowOrderPoints) {
  auto kp = KeyPair::generate();
  // Points of order 1, 2, 4, 8 (and non-canonical encodings of them).
  const char *bad[] = {
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0100000000000000000000000000000000000000000000000000000000000000",
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  };
  for (const char *h : bad) {
    CHECK(!x25519(kp.private_key, pk(h)).has_value());
  }
}

TEST(X25519RandomAgreement) {
  for (int i = 0; i < 20; ++i) {
    auto a = KeyPair::generate();
    auto b = KeyPair::generate();
    auto s1 = x25519(a.private_key, b.public_key);
    auto s2 = x25519(b.private_key, a.public_key);
    if (!s1 || !s2 || s1->bytes != s2->bytes) {
      CHECK(false);
      return;
    }
  }
  CHECK(KeyPair::generate().public_key != KeyPair::generate().public_key);
}

TEST(UtilHelpers) {
  CHECK(ct_equal(str("abc"), str("abc")));
  CHECK(!ct_equal(str("abc"), str("abd")));
  CHECK(!ct_equal(str("abc"), str("ab")));
  CHECK(ct_is_zero(std::vector<uint8_t>(5, 0)));
  CHECK(!ct_is_zero(std::vector<uint8_t>{0, 0, 1}));
}

TEST_MAIN()
