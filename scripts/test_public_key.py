"""Deterministic RFC 8017 encryption checks using the public lab certificate."""

import hashlib
from pathlib import Path
import re
import unittest

from host_cpp import run_cpp


def certificate_fixture():
    path = Path(__file__).resolve().parents[1] / "linux-lab/fs.cpp"
    text = path.read_text().split("constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_CERT[", 1)[1]
    array = text.split("{", 1)[1].split("}", 1)[0]
    return bytes(int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]+)", array))


def masked(data, seed):
    chunks = (len(data) + 31) // 32
    mask = b"".join(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest() for counter in range(chunks))
    return bytes(a ^ b for a, b in zip(data, mask))


class PublicKeyTests(unittest.TestCase):
    def test_rsa_encryption_encodings(self):
        certificate = certificate_fixture()
        # Existing 2048-bit X.509 fixture, positive DER INTEGER followed by e.
        offset = certificate.index(bytes.fromhex("0282010100")) + 5
        modulus = int.from_bytes(certificate[offset:offset + 256], "big")
        self.assertEqual(certificate[offset + 256:offset + 261], bytes.fromhex("0203010001"))

        def encrypt(encoded):
            self.assertEqual(len(encoded), 256)
            return pow(int.from_bytes(encoded, "big"), 65537, modulus).to_bytes(256, "big")

        message = bytes(range(37))
        seed = bytes(range(32))
        db = hashlib.sha256(b"").digest() + bytes(190 - len(message)) + b"\x01" + message
        masked_db = masked(db, seed)
        oaep = encrypt(b"\x00" + masked(seed, masked_db) + masked_db)
        # The deterministic provider returns [0, 1, ..., 63] per batch.
        padding = (bytes(range(1, 64)) * 4)[:253 - len(message)]
        pkcs1 = encrypt(b"\x00\x02" + padding + b"\x00" + message)
        source = r"""
#include <assert.h>
#include <lib/hash.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>

bool fixture_random(u8* out, usize bytes) {
    for (usize i = 0; i < bytes; ++i) {
        out[i] = static_cast<u8>(i);
    }
    return true;
}

int main() {
    using enum lib::PublicKeyEncoding;
    constexpr u8 MINIOS_TEST_PKEY_CERT_BYTES[] = {PUBLIC_CERTIFICATE};
    constexpr u8 MINIOS_TEST_PKEY_INPUT_BYTES[] = {INPUT_MESSAGE};
    constexpr u8 MINIOS_TEST_PKEY_OAEP_RESULT[] = {OAEP_CIPHERTEXT};
    constexpr u8 MINIOS_TEST_PKEY_PKCS1_RESULT[] = {PKCS1_CIPHERTEXT};
    const lib::Pkcs7Certificate cert{MINIOS_TEST_PKEY_CERT_BYTES, sizeof(MINIOS_TEST_PKEY_CERT_BYTES)};
    const lib::PublicKeyProfile oaep{MINIOS_LIB_PKCS7_ENCODING_OAEP, lib::MINIOS_LIB_HASH_SHA256_BYTES};
    const lib::PublicKeyProfile pkcs1{MINIOS_LIB_PKCS7_ENCODING_PKCS1, 0};
    u8 output[sizeof(MINIOS_TEST_PKEY_OAEP_RESULT)]{};
    const auto encrypt = [&](lib::PublicKeyProfile profile, lib::EncryptionRandom random) {
        return lib::rsa_encrypt(cert, profile, MINIOS_TEST_PKEY_INPUT_BYTES, sizeof(MINIOS_TEST_PKEY_INPUT_BYTES),
                                output, sizeof(output), random);
    };
    assert(encrypt(oaep, fixture_random));
    assert(memcmp(output, MINIOS_TEST_PKEY_OAEP_RESULT, sizeof(output)) == 0);
    assert(encrypt(pkcs1, fixture_random));
    assert(memcmp(output, MINIOS_TEST_PKEY_PKCS1_RESULT, sizeof(output)) == 0);
    const auto missing = [](u8*, usize) { return false; };
    assert(!encrypt(oaep, missing));
    assert(!encrypt(pkcs1, missing));
    const auto stuck = [](u8* buf, usize count) {
        memset(buf, 0, count);
        return true;
    };
    assert(!encrypt(pkcs1, stuck));
    assert(!lib::rsa_encrypt(cert, oaep, nullptr, 0, output, sizeof(output) - 1, fixture_random));
    assert(!lib::rsa_encrypt(cert, oaep, output, sizeof(output), output, sizeof(output), fixture_random));
    assert(memcmp(output, MINIOS_TEST_PKEY_PKCS1_RESULT, sizeof(output)) == 0);
}
"""
        for name, data in (("PUBLIC_CERTIFICATE", certificate), ("INPUT_MESSAGE", message),
                           ("OAEP_CIPHERTEXT", oaep), ("PKCS1_CIPHERTEXT", pkcs1)):
            source = source.replace(name, ",".join(map(str, data)))
        run_cpp(source, "kernel/src/lib/hash.cpp", "kernel/src/lib/pkcs7.cpp")
