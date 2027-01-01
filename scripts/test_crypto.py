"""Host known-answer tests for SHA-384/512, HMAC, AES-CBC and ESP counter modes."""

import hmac
import unittest

from host_cpp import run_cpp
from ipv6_peer import aes_cbc_decrypt, aes_cbc_encrypt, ipv6_hmac


MINIOS_TEST_CRYPTO_KNOWN_ANSWER_SOURCE = r"""
#include <assert.h>
#include <lib/crypto.hpp>
#include <lib/hash.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>

namespace {

using u8 = ::u8;
using usize = ::usize;

constexpr usize MINIOS_TEST_CRYPTO_DIGEST_BYTES = 64;
constexpr usize MINIOS_TEST_CRYPTO_AES_BLOCK_BYTES = 16;
constexpr usize MINIOS_TEST_CRYPTO_CBC_BLOCKS = 4;

bool parse_hex_bytes(const char* text, u8* out, usize capacity, usize& out_length) {
    const auto length = strlen(text);
    if ((length % 2) != 0 || length / 2 > capacity) {
        return false;
    }
    for (usize i = 0; i < length / 2; ++i) {
        u8 value = 0;
        for (usize nibble = 0; nibble < 2; ++nibble) {
            const auto ch = text[i * 2 + nibble];
            u8 digit = 0;
            if (ch >= '0' && ch <= '9') {
                digit = static_cast<u8>(ch - '0');
            } else if (ch >= 'a' && ch <= 'f') {
                digit = static_cast<u8>(ch - 'a' + 10);
            } else {
                return false;
            }
            value = static_cast<u8>((value << 4) | digit);
        }
        out[i] = value;
    }
    out_length = length / 2;
    return true;
}

void check_hash(const char* input, const char* expected_sha384, const char* expected_sha512) {
    const auto length = strlen(input);
    u8 expected_384[lib::MINIOS_LIB_HASH_SHA384_BYTES] = {};
    u8 expected_512[lib::MINIOS_LIB_HASH_SHA512_BYTES] = {};
    usize parsed = 0;
    assert(parse_hex_bytes(expected_sha384, expected_384, sizeof(expected_384), parsed));
    assert(parsed == sizeof(expected_384));
    assert(parse_hex_bytes(expected_sha512, expected_512, sizeof(expected_512), parsed));
    assert(parsed == sizeof(expected_512));
    lib::Sha512Context context{};
    lib::sha384_init(context);
    lib::sha384_update(context, reinterpret_cast<const u8*>(input), length);
    u8 digest_384[lib::MINIOS_LIB_HASH_SHA384_BYTES] = {};
    lib::sha384_final(context, digest_384);
    assert(memcmp(digest_384, expected_384, sizeof(digest_384)) == 0);
    lib::sha512_init(context);
    lib::sha512_update(context, reinterpret_cast<const u8*>(input), length);
    u8 digest_512[lib::MINIOS_LIB_HASH_SHA512_BYTES] = {};
    lib::sha512_final(context, digest_512);
    assert(memcmp(digest_512, expected_512, sizeof(digest_512)) == 0);
}

void check_hmac(const u8* key, usize key_length, const char* input, const char* expected_sha384,
                const char* expected_sha512) {
    u8 expected_384[lib::MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES] = {};
    u8 expected_512[lib::MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES] = {};
    usize parsed = 0;
    assert(parse_hex_bytes(expected_sha384, expected_384, sizeof(expected_384), parsed));
    assert(parsed == sizeof(expected_384));
    assert(parse_hex_bytes(expected_sha512, expected_512, sizeof(expected_512), parsed));
    assert(parsed == sizeof(expected_512));
    u8 actual_384[lib::MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES] = {};
    u8 actual_512[lib::MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES] = {};
    lib::hmac_sha384(key, key_length, reinterpret_cast<const u8*>(input), strlen(input), actual_384);
    lib::hmac_sha512(key, key_length, reinterpret_cast<const u8*>(input), strlen(input), actual_512);
    assert(memcmp(actual_384, expected_384, sizeof(actual_384)) == 0);
    assert(memcmp(actual_512, expected_512, sizeof(actual_512)) == 0);
}

void check_rfc4106(const char* material_hex, const char* iv_hex, const char* aad_hex,
                   const char* plaintext_hex, const char* wire_hex) {
    constexpr usize MINIOS_TEST_CRYPTO_GCM_TEXT_BYTES = 28;
    constexpr usize MINIOS_TEST_CRYPTO_GCM_MATERIAL_BYTES = 20;
    constexpr usize MINIOS_TEST_CRYPTO_GCM_AAD_BYTES = 12;
    constexpr usize MINIOS_TEST_CRYPTO_GCM_TAGS[] = {8, 12, 16};
    u8 material[MINIOS_TEST_CRYPTO_GCM_MATERIAL_BYTES]{};
    u8 iv[lib::MINIOS_LIB_CRYPTO_CTR_IV_BYTES]{};
    u8 aad[MINIOS_TEST_CRYPTO_GCM_AAD_BYTES]{};
    u8 original[MINIOS_TEST_CRYPTO_GCM_TEXT_BYTES]{};
    u8 expected[sizeof(original) + lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    u8 data[sizeof(original)]{};
    usize parsed = 0;
    usize aad_bytes = 0;
    usize length = 0;
    assert(parse_hex_bytes(material_hex, material, sizeof(material), parsed) && parsed == sizeof(material));
    assert(parse_hex_bytes(iv_hex, iv, sizeof(iv), parsed) && parsed == sizeof(iv));
    assert(parse_hex_bytes(aad_hex, aad, sizeof(aad), aad_bytes));
    assert(parse_hex_bytes(plaintext_hex, original, sizeof(original), length));
    assert(parse_hex_bytes(wire_hex, expected, sizeof(expected), parsed));
    assert(parsed == length + lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    lib::EspGcmPacket packet{material, sizeof(material), iv, aad, aad_bytes, data, length};
    u8 tag[lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    assert(!packet.seal(tag, sizeof(tag) - 1));
    for (const auto bytes : MINIOS_TEST_CRYPTO_GCM_TAGS) {
        memcpy(data, original, length);
        memset(tag, 0, sizeof(tag));
        assert(packet.seal(tag, bytes));
        assert(!memcmp(data, expected, length));
        assert(!memcmp(tag, expected + length, bytes));
        tag[bytes - 1] ^= 1;
        assert(!packet.open(tag, bytes) && !memcmp(data, expected, length));
        tag[bytes - 1] ^= 1;
        aad[0] ^= 1;
        assert(!packet.open(tag, bytes) && !memcmp(data, expected, length));
        aad[0] ^= 1;
        assert(packet.open(tag, bytes) && !memcmp(data, original, length));
    }
}

void check_rfc3686(const char* material_hex, const char* iv_hex, const char* ciphertext_hex) {
    constexpr usize MINIOS_TEST_CRYPTO_CTR_MESSAGE_BYTES = 36;
    constexpr usize MINIOS_TEST_CRYPTO_CTR_MATERIAL_BYTES =
        lib::MINIOS_LIB_CRYPTO_AES_MAX_KEY_BYTES + lib::MINIOS_LIB_CRYPTO_CTR_SALT_BYTES;
    constexpr u64 MINIOS_TEST_CRYPTO_CTR_OVERFLOW_BYTES =
        static_cast<u64>(UINT32_MAX) * lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES + 1;
    u8 material[MINIOS_TEST_CRYPTO_CTR_MATERIAL_BYTES]{};
    u8 iv[lib::MINIOS_LIB_CRYPTO_CTR_IV_BYTES]{};
    u8 expected[MINIOS_TEST_CRYPTO_CTR_MESSAGE_BYTES]{};
    u8 data[MINIOS_TEST_CRYPTO_CTR_MESSAGE_BYTES]{};
    usize material_bytes = 0;
    usize parsed = 0;
    assert(parse_hex_bytes(material_hex, material, sizeof(material), material_bytes));
    assert(parse_hex_bytes(iv_hex, iv, sizeof(iv), parsed) && parsed == sizeof(iv));
    assert(parse_hex_bytes(ciphertext_hex, expected, sizeof(expected), parsed) && parsed == sizeof(data));
    for (usize i = 0; i < sizeof(data); ++i) {
        data[i] = static_cast<u8>(i);
    }
    assert(!lib::aes_ctr_rfc3686(material, material_bytes - 1, iv, data, sizeof(data)));
    assert(!lib::aes_ctr_rfc3686(material, material_bytes, iv, data, MINIOS_TEST_CRYPTO_CTR_OVERFLOW_BYTES));
    assert(lib::aes_ctr_rfc3686(material, material_bytes, iv, data, sizeof(data)));
    assert(!memcmp(data, expected, sizeof(data)));
    assert(lib::aes_ctr_rfc3686(material, material_bytes, iv, data, sizeof(data)));
    for (usize i = 0; i < sizeof(data); ++i) {
        assert(data[i] == i);
    }
}

void check_aes_cbc(const char* key_hex, const char* plaintext_hex, const char* ciphertext_hex) {
    u8 key[lib::MINIOS_LIB_CRYPTO_AES_MAX_KEY_BYTES] = {};
    u8 plaintext[MINIOS_TEST_CRYPTO_CBC_BLOCKS * MINIOS_TEST_CRYPTO_AES_BLOCK_BYTES] = {};
    u8 ciphertext[MINIOS_TEST_CRYPTO_CBC_BLOCKS * MINIOS_TEST_CRYPTO_AES_BLOCK_BYTES] = {};
    u8 iv[MINIOS_TEST_CRYPTO_AES_BLOCK_BYTES] = {};
    usize key_length = 0;
    usize plaintext_length = 0;
    usize ciphertext_length = 0;
    assert(parse_hex_bytes(key_hex, key, sizeof(key), key_length));
    assert(parse_hex_bytes(plaintext_hex, plaintext, sizeof(plaintext), plaintext_length));
    assert(parse_hex_bytes(ciphertext_hex, ciphertext, sizeof(ciphertext), ciphertext_length));
    assert(plaintext_length == sizeof(plaintext));
    assert(ciphertext_length == sizeof(ciphertext));
    const char iv_hex[] = "000102030405060708090a0b0c0d0e0f";
    usize iv_length = 0;
    assert(parse_hex_bytes(iv_hex, iv, sizeof(iv), iv_length));
    assert(iv_length == sizeof(iv));
    u8 buffer[MINIOS_TEST_CRYPTO_CBC_BLOCKS * MINIOS_TEST_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(buffer, plaintext, sizeof(buffer));
    assert(lib::aes_cbc_encrypt(key, key_length, iv, buffer, sizeof(buffer)));
    assert(memcmp(buffer, ciphertext, sizeof(buffer)) == 0);
    assert(lib::aes_cbc_decrypt(key, key_length, iv, buffer, sizeof(buffer)));
    assert(memcmp(buffer, plaintext, sizeof(buffer)) == 0);
    assert(!lib::aes_cbc_encrypt(key, key_length, iv, buffer, sizeof(buffer) - 1));
}

}  // namespace

int main() {
    // Linux v6.12 crypto/testmgr.h, RFC 4106 vectors. The explicit IV is
    // passed separately from the authenticated SPI and sequence number.
    check_rfc4106("0000000000000000000000000000000000000000", "0000000000000000", "0000000000000000",
                  "00000000000000000000000000000000",
                  "0388dace60b6a392f328c2b971b2fe7897fe4c23374201e0819f8dc5d741a01b");
    check_rfc4106("3de09874b388e6491988d0c3607eae1f57690e43", "4e280000a2fca1a3", "42f67e3f1010101010101010",
                  "4500001c42a200008001441f406793b6e00000020a00f5ff01020201",
                  "fba2ca845e5df9f0f22c3e6e86dd831e1fc65792cd1af9130e1379ed369f071f35e034be95f112e4e7d05d35");
    // RFC 3686 section 6, test vectors 3, 6 and 9, including partial tails.
    check_rfc3686("7691be035e5020a8ac6e618529f9a0dc00e0017b", "27777f3f4a1786f0",
                  "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef3105325b2072f");
    check_rfc3686("02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe0007bdfd", "5cbd60278dcc0912",
                  "96893fc55e5c722f540b7dd1ddf7e758d288bc95c69165884536c811662f2188abee0935");
    check_rfc3686("ff7a617ce69148e4f1726e2f43581de2aa62d9f805532edff1eed687fb54153d001cc5b7",
                  "51a51d70a1c11148", "eb6c52821d0bbbf7ce7594462aca4faab407df866569fd07f48cc0b583d6071f1ec0e6b8");
    u8 key[20] = {};
    memset(key, 0x0b, sizeof(key));
    check_hash("abc",
               "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    check_hmac(key, sizeof(key), "Hi There",
               "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
               "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    check_aes_cbc("2b7e151628aed2a6abf7158809cf4f3c",
                  "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
                  "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    check_aes_cbc("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                  "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
                  "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd");
    check_aes_cbc("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                  "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
                  "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
    return 0;
}
"""


MINIOS_TEST_CRYPTO_AES_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
MINIOS_TEST_CRYPTO_AES_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
MINIOS_TEST_CRYPTO_AES_VECTORS = (
    (
        bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7",
    ),
    (
        bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
        "4f021db243bc633d7178183a9fa071e8"
        "b4d9ada9ad7dedf4e5e738763f69145a"
        "571b242012fb7ae07fa9baac3df102e0"
        "08b0e27988598881d920a9e64f5615cd",
    ),
    (
        bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b",
    ),
)


class CryptoTests(unittest.TestCase):
    def test_hmac_drbg_requests_and_state_refresh(self):
        # Separate reference using Python's HMAC. Fixed input is a fixture,
        # never a seed for the guest's runtime random source.
        seed = bytes(range(48))
        key, value = bytes(32), bytes([1]) * 32
        for prefix in (b"\x00", b"\x01"):
            key = hmac.digest(key, value + prefix + seed, "sha256")
            value = hmac.digest(key, value, "sha256")
        expected = bytearray()
        for count in (1, 32, 65, 256):
            output = bytearray()
            while len(output) < count:
                value = hmac.digest(key, value, "sha256")
                output.extend(value)
            expected.extend(output[:count])
            key = hmac.digest(key, value + b"\x00", "sha256")
            value = hmac.digest(key, value, "sha256")
        entropy = bytes(reversed(seed))
        for prefix in (b"\x00", b"\x01"):
            key = hmac.digest(key, value + prefix + entropy, "sha256")
            value = hmac.digest(key, value, "sha256")
        expected.extend(hmac.digest(key, value, "sha256"))
        source = r"""
#include <assert.h>
#include <lib/hmac_drbg.hpp>
#include <lib/string.hpp>

int main() {
    constexpr usize MINIOS_TEST_DRBG_REQUESTS[] = {1, 32, 65, 256};
    constexpr u8 MINIOS_TEST_DRBG_EXPECTED[] = {EXPECTED_BYTES};
    u8 seed[lib::HmacDrbg::MINIOS_LIB_DRBG_SEED_BYTES]{};
    for (usize i = 0; i < sizeof(seed); ++i) {
        seed[i] = static_cast<u8>(i);
    }
    lib::HmacDrbg generator{};
    u8 result[lib::HmacDrbg::MINIOS_LIB_DRBG_OUTPUT_LIMIT + 1]{};
    assert(!generator.generate(result, 1) && result[0] == 0);
    assert(!generator.reseed(seed));
    generator.instantiate(seed);
    assert(!generator.generate(nullptr, 1));
    assert(!generator.generate(result, sizeof(result)));
    assert(generator.generate(nullptr, 0));
    usize offset = 0;
    for (const auto count : MINIOS_TEST_DRBG_REQUESTS) {
        assert(generator.generate(result, count));
        assert(memcmp(result, MINIOS_TEST_DRBG_EXPECTED + offset, count) == 0);
        offset += count;
    }
    u8 entropy[sizeof(seed)]{};
    for (usize i = 0; i < sizeof(seed); ++i) {
        entropy[i] = seed[sizeof(seed) - i - 1];
    }
    const auto final_bytes = sizeof(MINIOS_TEST_DRBG_EXPECTED) - offset;
    assert(generator.reseed(entropy));
    assert(generator.generate(result, final_bytes));
    assert(memcmp(result, MINIOS_TEST_DRBG_EXPECTED + offset, final_bytes) == 0);
    generator.clear();
    assert(!generator.reseed(entropy));
    assert(!generator.generate(result, 1));
    generator.instantiate(seed);
    assert(generator.generate(result, 1) && result[0] == MINIOS_TEST_DRBG_EXPECTED[0]);
}
"""
        run_cpp(source.replace("EXPECTED_BYTES", ",".join(map(str, expected))),
                "kernel/src/lib/hash.cpp", "kernel/src/lib/crypto.cpp", "kernel/src/lib/hmac_drbg.cpp")

    def test_entropy_refresh_timing_and_dma_ownership(self):
        run_cpp(r"""
#include <assert.h>
#include <drivers/detail/random.hpp>

int main() {
    using namespace drivers::random::detail;
    using enum EntropyAction;
    constexpr u64 MINIOS_TEST_ENTROPY_INTERVAL_TICKS = 6000;
    constexpr u64 MINIOS_TEST_ENTROPY_TIMEOUT_TICKS = 100;
    constexpr u32 MINIOS_TEST_ENTROPY_PARTIAL_BYTES = 17;
    Seed seed{};
    SeedHistory history{};
    assert(!history.accept(seed));
    seed[0] = 1;
    assert(history.accept(seed));
    assert(!history.accept(seed));
    seed[1] = 1;
    assert(history.accept(seed));

    Refresh refresh{MINIOS_TEST_ENTROPY_INTERVAL_TICKS, MINIOS_TEST_ENTROPY_TIMEOUT_TICKS};
    auto now = MINIOS_TEST_ENTROPY_INTERVAL_TICKS;
    assert(refresh.poll(now - 1) == MINIOS_DRIVERS_RNG_ACTION_IDLE);
    assert(refresh.poll(now) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(refresh.pending() && refresh.offset() == 0);
    assert(refresh.complete(++now, MINIOS_TEST_ENTROPY_PARTIAL_BYTES) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(refresh.offset() == MINIOS_TEST_ENTROPY_PARTIAL_BYTES);
    assert(refresh.complete(++now, sizeof(seed) - refresh.offset()) == MINIOS_DRIVERS_RNG_ACTION_RESEED);
    assert(!refresh.pending());
    now += MINIOS_TEST_ENTROPY_INTERVAL_TICKS;
    assert(refresh.poll(now) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(refresh.complete(now + 1, 1) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    now += MINIOS_TEST_ENTROPY_TIMEOUT_TICKS;
    assert(refresh.poll(now) == MINIOS_DRIVERS_RNG_ACTION_IDLE && refresh.pending());
    assert(refresh.complete(now, sizeof(seed) - 1) == MINIOS_DRIVERS_RNG_ACTION_DISCARD);
    assert(!refresh.pending());
    now += MINIOS_TEST_ENTROPY_INTERVAL_TICKS;
    assert(refresh.poll(now) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(refresh.offset() == 0);
    assert(refresh.complete(now, sizeof(seed) + 1) == MINIOS_DRIVERS_RNG_ACTION_STOP);
    assert(refresh.poll(now + MINIOS_TEST_ENTROPY_INTERVAL_TICKS) == MINIOS_DRIVERS_RNG_ACTION_IDLE);

    Refresh wrap{MINIOS_TEST_ENTROPY_INTERVAL_TICKS, MINIOS_TEST_ENTROPY_TIMEOUT_TICKS};
    assert(wrap.poll(UINT64_MAX) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(wrap.complete(0, sizeof(seed)) == MINIOS_DRIVERS_RNG_ACTION_RESEED);
    assert(wrap.poll(MINIOS_TEST_ENTROPY_INTERVAL_TICKS) == MINIOS_DRIVERS_RNG_ACTION_SUBMIT);
    assert(wrap.complete(MINIOS_TEST_ENTROPY_INTERVAL_TICKS, 0) == MINIOS_DRIVERS_RNG_ACTION_STOP);
}
""", "kernel/src/lib/hash.cpp")

    def test_known_answers(self):
        run_cpp(MINIOS_TEST_CRYPTO_KNOWN_ANSWER_SOURCE, "kernel/src/lib/hash.cpp", "kernel/src/lib/crypto.cpp")

    def test_peer_aes_and_hmac_vectors(self):
        for key, expected in MINIOS_TEST_CRYPTO_AES_VECTORS:
            with self.subTest(key_length=len(key)):
                ciphertext = aes_cbc_encrypt(key, MINIOS_TEST_CRYPTO_AES_IV, MINIOS_TEST_CRYPTO_AES_PLAINTEXT)
                self.assertEqual(ciphertext.hex(), expected)
                self.assertEqual(
                    aes_cbc_decrypt(key, MINIOS_TEST_CRYPTO_AES_IV, ciphertext), MINIOS_TEST_CRYPTO_AES_PLAINTEXT
                )
        key = bytes([0x0B]) * 20
        data = b"Hi There"
        self.assertEqual(
            ipv6_hmac(key, data, "sha384").hex(),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
            "faea9ea9076ede7f4af152e8b2fa9cb6",
        )
        self.assertEqual(
            ipv6_hmac(key, data, "sha512").hex(),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        )


if __name__ == "__main__":
    unittest.main()
