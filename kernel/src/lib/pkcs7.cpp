#include <lib/hash.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>

namespace lib {
namespace {

constexpr u8 MINIOS_LIB_PKCS7_TAG_INTEGER = 0x02;
constexpr u8 MINIOS_LIB_PKCS7_TAG_BIT_STRING = 0x03;
constexpr u8 MINIOS_LIB_PKCS7_TAG_OCTET_STRING = 0x04;
constexpr u8 MINIOS_LIB_PKCS7_TAG_NULL = 0x05;
constexpr u8 MINIOS_LIB_PKCS7_TAG_OID = 0x06;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SEQUENCE = 0x30;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SET = 0x31;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_0 = 0xa0;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_1 = 0xa1;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SET_REPLACEMENT = 0x31;
constexpr u8 MINIOS_LIB_PKCS7_HIGH_TAG_MASK = 0x1f;
constexpr u8 MINIOS_LIB_PKCS7_LENGTH_LONG_FLAG = 0x80;
constexpr u8 MINIOS_LIB_PKCS7_LENGTH_LOW_MASK = 0x7f;
constexpr usize MINIOS_LIB_PKCS7_LENGTH_MAX_BYTES = 4;
constexpr usize MINIOS_LIB_PKCS7_HASH_SHA256_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_HASH_SHA512_BYTES = 64;
constexpr usize MINIOS_LIB_PKCS7_MAX_HASH_BYTES = MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
constexpr usize MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS = 8;
constexpr usize MINIOS_LIB_PKCS7_MAX_TRUSTED_CERTS = 8;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_BITS = 4096;
constexpr usize MINIOS_LIB_PKCS7_RSA_MIN_BITS = 1024;
constexpr usize MINIOS_LIB_PKCS7_RSA_LIMB_BITS = 32;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_LIMBS = MINIOS_LIB_PKCS7_RSA_MAX_BITS / MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_BYTES = MINIOS_LIB_PKCS7_RSA_MAX_BITS / 8;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_EXPONENT_BYTES = 8;
constexpr u64 MINIOS_LIB_PKCS7_RSA_PUBLIC_EXPONENT_MIN = 3;
constexpr u8 MINIOS_LIB_PKCS7_RSA_EM_PADDING_BYTE = 0xff;
constexpr u8 MINIOS_LIB_PKCS7_RSA_EM_SEPARATOR_BYTE = 0x00;
constexpr usize MINIOS_LIB_PKCS7_RSA_EM_MIN_PADDING = 8;
constexpr usize MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES = 19;
constexpr usize MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES = 19;
constexpr u8 MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO[MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
};
constexpr u8 MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO[MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
};

constexpr u8 MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
constexpr u8 MINIOS_LIB_PKCS7_OID_SIGNED_DATA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
constexpr u8 MINIOS_LIB_PKCS7_OID_DATA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
constexpr u8 MINIOS_LIB_PKCS7_OID_CONTENT_TYPE[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03};

struct DerTlv {
    u8 tag = 0;
    const u8* value = nullptr;
    usize length = 0;
    const u8* raw = nullptr;
    usize raw_length = 0;
};

struct DerCursor {
    const u8* data = nullptr;
    usize size = 0;
    usize offset = 0;

    bool empty() const { return this->offset >= this->size; }
};

struct DerSlice {
    const u8* data = nullptr;
    usize size = 0;
};

enum class HashAlgorithm : u8 {
    MINIOS_LIB_PKCS7_HASH_NONE = 0,
    MINIOS_LIB_PKCS7_HASH_SHA256 = 1,
    MINIOS_LIB_PKCS7_HASH_SHA512 = 2,
};

struct HashValue {
    u8 bytes[MINIOS_LIB_PKCS7_MAX_HASH_BYTES]{};
    usize size = 0;
};

struct X509Info {
    const u8* issuer = nullptr;
    usize issuer_length = 0;
    const u8* serial = nullptr;
    usize serial_length = 0;
    const u8* spki = nullptr;
    usize spki_length = 0;
    const u8* modulus = nullptr;
    usize modulus_length = 0;
    const u8* exponent = nullptr;
    usize exponent_length = 0;
};

struct SignerIdentifier {
    const u8* issuer = nullptr;
    usize issuer_length = 0;
    const u8* serial = nullptr;
    usize serial_length = 0;
};

struct SignedAttrsInfo {
    bool present = false;
    DerTlv tlv{};
};

enum class RsaVerifyResult : u8 {
    MINIOS_LIB_PKCS7_RSA_OK,
    MINIOS_LIB_PKCS7_RSA_MALFORMED,
    MINIOS_LIB_PKCS7_RSA_MISMATCH,
};

bool oid_matches(const DerTlv& tlv, const u8* oid, usize oid_length) {
    if (tlv.tag != MINIOS_LIB_PKCS7_TAG_OID) {
        return false;
    }
    if (tlv.length != oid_length) {
        return false;
    }
    return memcmp(tlv.value, oid, oid_length) == 0;
}

bool cursor_read(DerCursor& cursor, DerTlv& out) {
    if (cursor.offset >= cursor.size) {
        return false;
    }
    const auto start = cursor.offset;
    const auto* const base = cursor.data;
    const auto tag = base[start];
    if ((tag & MINIOS_LIB_PKCS7_HIGH_TAG_MASK) == MINIOS_LIB_PKCS7_HIGH_TAG_MASK) {
        return false;
    }
    auto pos = start + 1;
    if (pos >= cursor.size) {
        return false;
    }
    const auto length_byte = base[pos];
    ++pos;
    usize length = 0;
    if ((length_byte & MINIOS_LIB_PKCS7_LENGTH_LONG_FLAG) == 0) {
        length = length_byte;
    } else {
        const auto count = static_cast<usize>(length_byte & MINIOS_LIB_PKCS7_LENGTH_LOW_MASK);
        if (count == 0) {
            return false;
        }
        if (count > MINIOS_LIB_PKCS7_LENGTH_MAX_BYTES) {
            return false;
        }
        if (count > cursor.size - pos) {
            return false;
        }
        for (usize i = 0; i < count; ++i) {
            const auto shift = (count - 1 - i) * 8;
            length |= static_cast<usize>(base[pos + i]) << shift;
        }
        pos += count;
    }
    if (length > cursor.size - pos) {
        return false;
    }
    out.tag = tag;
    out.value = base + pos;
    out.length = length;
    out.raw = base + start;
    out.raw_length = (pos - start) + length;
    cursor.offset = pos + length;
    return true;
}

bool cursor_expect(DerCursor& cursor, u8 tag, DerTlv& out) {
    if (!cursor_read(cursor, out)) {
        return false;
    }
    return out.tag == tag;
}

bool cursor_skip_optional_null(DerCursor& cursor) {
    if (cursor.empty()) {
        return true;
    }
    const auto saved = cursor.offset;
    DerTlv param{};
    if (!cursor_read(cursor, param)) {
        cursor.offset = saved;
        return false;
    }
    if (param.tag == MINIOS_LIB_PKCS7_TAG_NULL) {
        if (param.length != 0) {
            cursor.offset = saved;
            return false;
        }
        return true;
    }
    cursor.offset = saved;
    return false;
}

bool parse_hash_algorithm(DerCursor& cursor, HashAlgorithm& algorithm, const u8*& oid, usize& oid_length) {
    DerTlv sequence{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, sequence)) {
        return false;
    }
    DerCursor inner{sequence.value, sequence.length, 0};
    DerTlv oid_tlv{};
    if (!cursor_expect(inner, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
        return false;
    }
    algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    if (oid_matches(oid_tlv, MINIOS_LIB_PKCS7_OID_SHA256, sizeof(MINIOS_LIB_PKCS7_OID_SHA256))) {
        algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256;
    } else if (oid_matches(oid_tlv, MINIOS_LIB_PKCS7_OID_SHA512, sizeof(MINIOS_LIB_PKCS7_OID_SHA512))) {
        algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
    }
    oid = oid_tlv.value;
    oid_length = oid_tlv.length;
    if (!inner.empty()) {
        if (!cursor_skip_optional_null(inner)) {
            return false;
        }
    }
    return inner.empty();
}

void hash_init(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512) {
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_init(sha256);
    } else {
        sha512_init(sha512);
    }
}

void hash_update(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512, const u8* data, usize length) {
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_update(sha256, data, length);
    } else {
        sha512_update(sha512, data, length);
    }
}

void hash_final(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512, HashValue& out) {
    out = {};
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_final(sha256, out.bytes);
        out.size = MINIOS_LIB_PKCS7_HASH_SHA256_BYTES;
    } else {
        sha512_final(sha512, out.bytes);
        out.size = MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
    }
}

HashValue hash_data(HashAlgorithm algorithm, const u8* data, usize length) {
    Sha256Context sha256{};
    Sha512Context sha512{};
    HashValue out{};
    hash_init(algorithm, sha256, sha512);
    if (length) {
        hash_update(algorithm, sha256, sha512, data, length);
    }
    hash_final(algorithm, sha256, sha512, out);
    return out;
}

bool hash_signed_attrs(HashAlgorithm algorithm, const DerTlv& attrs, HashValue& out) {
    if (attrs.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        return false;
    }
    const auto header_length = attrs.raw_length - attrs.length;
    if (header_length == 0) {
        return false;
    }
    Sha256Context sha256{};
    Sha512Context sha512{};
    hash_init(algorithm, sha256, sha512);
    const u8 set_tag = MINIOS_LIB_PKCS7_TAG_SET_REPLACEMENT;
    hash_update(algorithm, sha256, sha512, &set_tag, 1);
    if (header_length > 1) {
        hash_update(algorithm, sha256, sha512, attrs.raw + 1, header_length - 1);
    }
    hash_update(algorithm, sha256, sha512, attrs.value, attrs.length);
    hash_final(algorithm, sha256, sha512, out);
    return true;
}

bool parse_rsa_public_key(const DerTlv& spki_tlv, X509Info& out) {
    DerCursor spki{spki_tlv.value, spki_tlv.length, 0};
    DerTlv alg_tlv{};
    if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_SEQUENCE, alg_tlv)) {
        return false;
    }
    DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
    DerTlv oid{};
    if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
        return false;
    }
    if (!oid_matches(oid, MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION, sizeof(MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION))) {
        return false;
    }
    if (!alg.empty()) {
        if (!cursor_skip_optional_null(alg)) {
            return false;
        }
    }
    if (!alg.empty()) {
        return false;
    }
    DerTlv bit_string{};
    if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_BIT_STRING, bit_string)) {
        return false;
    }
    if (!spki.empty()) {
        return false;
    }
    if (bit_string.length < 2) {
        return false;
    }
    if (bit_string.value[0] != 0) {
        return false;
    }
    DerCursor key_bits{bit_string.value + 1, bit_string.length - 1, 0};
    DerTlv rsa_tlv{};
    if (!cursor_expect(key_bits, MINIOS_LIB_PKCS7_TAG_SEQUENCE, rsa_tlv)) {
        return false;
    }
    if (!key_bits.empty()) {
        return false;
    }
    DerCursor rsa{rsa_tlv.value, rsa_tlv.length, 0};
    DerTlv modulus{};
    DerTlv exponent{};
    if (!cursor_expect(rsa, MINIOS_LIB_PKCS7_TAG_INTEGER, modulus)) {
        return false;
    }
    if (!cursor_expect(rsa, MINIOS_LIB_PKCS7_TAG_INTEGER, exponent)) {
        return false;
    }
    if (!rsa.empty()) {
        return false;
    }
    if (!modulus.length || !exponent.length) {
        return false;
    }
    if (modulus.value[0] & 0x80U) {
        return false;
    }
    if (exponent.value[0] & 0x80U) {
        return false;
    }
    out.modulus = modulus.value;
    out.modulus_length = modulus.length;
    out.exponent = exponent.value;
    out.exponent_length = exponent.length;
    return true;
}

bool parse_x509(const u8* der, usize size, X509Info& out) {
    if (!der || !size) {
        return false;
    }
    DerCursor root_cursor{der, size, 0};
    DerTlv certificate{};
    if (!cursor_expect(root_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, certificate)) {
        return false;
    }
    if (!root_cursor.empty()) {
        return false;
    }
    DerCursor certificate_body{certificate.value, certificate.length, 0};
    DerTlv tbs{};
    DerTlv signature_algorithm{};
    DerTlv signature_value{};
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, tbs)) {
        return false;
    }
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signature_algorithm)) {
        return false;
    }
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_BIT_STRING, signature_value)) {
        return false;
    }
    if (!certificate_body.empty()) {
        return false;
    }
    (void)signature_algorithm;
    (void)signature_value;
    DerCursor tbs_cursor{tbs.value, tbs.length, 0};
    DerTlv serial{};
    if (!cursor_read(tbs_cursor, serial)) {
        return false;
    }
    if (serial.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, serial)) {
            return false;
        }
    } else if (serial.tag != MINIOS_LIB_PKCS7_TAG_INTEGER) {
        return false;
    }
    DerTlv tbs_signature_algorithm{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, tbs_signature_algorithm)) {
        return false;
    }
    (void)tbs_signature_algorithm;
    DerTlv issuer{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, issuer)) {
        return false;
    }
    DerTlv validity{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, validity)) {
        return false;
    }
    DerTlv subject{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, subject)) {
        return false;
    }
    (void)validity;
    (void)subject;
    DerTlv spki{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, spki)) {
        return false;
    }
    out.issuer = issuer.raw;
    out.issuer_length = issuer.raw_length;
    out.serial = serial.value;
    out.serial_length = serial.length;
    out.spki = spki.raw;
    out.spki_length = spki.raw_length;
    if (!parse_rsa_public_key(spki, out)) {
        return false;
    }
    if (!out.modulus_length || !out.exponent_length) {
        return false;
    }
    return true;
}

usize strip_integer_padding(const u8* data, usize length) {
    usize offset = 0;
    while (offset + 1 < length) {
        if (data[offset] != 0) {
            break;
        }
        ++offset;
    }
    return offset;
}

bool integers_equal(const u8* lhs, usize lhs_length, const u8* rhs, usize rhs_length) {
    if (!lhs || !rhs) {
        return false;
    }
    if (!lhs_length || !rhs_length) {
        return false;
    }
    const auto lhs_offset = strip_integer_padding(lhs, lhs_length);
    const auto rhs_offset = strip_integer_padding(rhs, rhs_length);
    if (lhs_length - lhs_offset != rhs_length - rhs_offset) {
        return false;
    }
    return memcmp(lhs + lhs_offset, rhs + rhs_offset, lhs_length - lhs_offset) == 0;
}

bool load_limbs(const u8* data, usize length, u32* out, usize max_limbs, usize& out_limbs, usize& significant_bytes) {
    if (!data || !length) {
        return false;
    }
    usize start = 0;
    while (start < length && data[start] == 0) {
        ++start;
    }
    if (start == length) {
        return false;
    }
    const auto bytes = length - start;
    if (bytes > max_limbs * (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8)) {
        return false;
    }
    const auto limbs = (bytes + (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8) - 1) / (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
    memset(out, 0, max_limbs * sizeof(u32));
    for (usize i = 0; i < bytes; ++i) {
        const auto byte = data[start + bytes - 1 - i];
        const auto limb_index = i / (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
        const auto shift = (i % (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8)) * 8;
        out[limb_index] |= static_cast<u32>(byte) << shift;
    }
    out_limbs = limbs;
    significant_bytes = bytes;
    return true;
}

bool load_exponent(const u8* data, usize length, u64& exponent) {
    if (!data || !length) {
        return false;
    }
    usize start = 0;
    while (start < length && data[start] == 0) {
        ++start;
    }
    if (start == length) {
        return false;
    }
    const auto bytes = length - start;
    if (bytes > MINIOS_LIB_PKCS7_RSA_MAX_EXPONENT_BYTES) {
        return false;
    }
    u64 value = 0;
    for (usize i = 0; i < bytes; ++i) {
        value = (value << 8) | static_cast<u64>(data[start + i]);
    }
    if (value < MINIOS_LIB_PKCS7_RSA_PUBLIC_EXPONENT_MIN) {
        return false;
    }
    exponent = value;
    return true;
}

bool limbs_greater_or_equal(const u32* lhs, const u32* rhs, usize count) {
    for (usize i = count; i > 0; --i) {
        const auto index = i - 1;
        if (lhs[index] > rhs[index]) {
            return true;
        }
        if (lhs[index] < rhs[index]) {
            return false;
        }
    }
    return true;
}

void limbs_subtract(u32* lhs, const u32* rhs, usize count) {
    u64 borrow = 0;
    for (usize i = 0; i < count; ++i) {
        const auto sub = static_cast<u64>(rhs[i]) + borrow;
        const auto value = static_cast<u64>(lhs[i]);
        borrow = value < sub ? 1 : 0;
        lhs[i] = static_cast<u32>(value - sub);
    }
}

u32 compute_n0inv(u32 modulus_low) {
    u32 inverse = 1;
    for (usize i = 0; i < 5; ++i) {
        inverse = inverse * (2U - modulus_low * inverse);
    }
    return 0U - inverse;
}

void montgomery_multiply(u32* out, const u32* lhs, const u32* rhs, const u32* modulus, usize limbs, u32 n0inv) {
    u64 temp[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS + 2]{};
    for (usize i = 0; i < limbs; ++i) {
        u64 carry = 0;
        for (usize j = 0; j < limbs; ++j) {
            const auto acc = temp[j] + static_cast<u64>(lhs[j]) * rhs[i] + carry;
            temp[j] = static_cast<u32>(acc);
            carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        }
        auto acc = temp[limbs] + carry;
        temp[limbs] = static_cast<u32>(acc);
        temp[limbs + 1] = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;

        const auto q = static_cast<u32>(static_cast<u32>(temp[0]) * n0inv);
        acc = temp[0] + static_cast<u64>(q) * modulus[0];
        carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        for (usize j = 1; j < limbs; ++j) {
            acc = temp[j] + static_cast<u64>(q) * modulus[j] + carry;
            temp[j - 1] = static_cast<u32>(acc);
            carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        }
        acc = temp[limbs] + carry;
        temp[limbs - 1] = static_cast<u32>(acc);
        carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        temp[limbs] = temp[limbs + 1] + carry;
    }
    u32 result[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    for (usize i = 0; i < limbs; ++i) {
        result[i] = static_cast<u32>(temp[i]);
    }
    const auto high = temp[limbs] != 0;
    const auto need_subtract = high || limbs_greater_or_equal(result, modulus, limbs);
    if (need_subtract) {
        limbs_subtract(result, modulus, limbs);
    }
    memcpy(out, result, limbs * sizeof(u32));
}

void calculate_r2(u32* out, const u32* modulus, usize limbs) {
    memset(out, 0, limbs * sizeof(u32));
    out[0] = 1;
    const auto iterations = limbs * MINIOS_LIB_PKCS7_RSA_LIMB_BITS * 2;
    for (usize i = 0; i < iterations; ++i) {
        u32 carry = 0;
        for (usize j = 0; j < limbs; ++j) {
            const auto next = out[j] >> (MINIOS_LIB_PKCS7_RSA_LIMB_BITS - 1);
            out[j] = (out[j] << 1) | carry;
            carry = next;
        }
        const auto need_subtract = carry != 0 || limbs_greater_or_equal(out, modulus, limbs);
        if (need_subtract) {
            limbs_subtract(out, modulus, limbs);
        }
    }
}

bool montgomery_power(const u32* modulus, usize limbs, u32 n0inv, const u32* base, u64 exponent, u32* out) {
    if (!exponent) {
        return false;
    }
    u32 r2[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    u32 base_mont[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    u32 acc[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    u32 one[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    calculate_r2(r2, modulus, limbs);
    one[0] = 1;
    montgomery_multiply(base_mont, base, r2, modulus, limbs, n0inv);
    montgomery_multiply(acc, one, r2, modulus, limbs, n0inv);
    int top_bit = -1;
    for (int bit = 63; bit >= 0; --bit) {
        const auto mask = 1ULL << static_cast<usize>(bit);
        if ((exponent & mask) != 0) {
            top_bit = bit;
            break;
        }
    }
    if (top_bit < 0) {
        return false;
    }
    for (int bit = top_bit; bit >= 0; --bit) {
        montgomery_multiply(acc, acc, acc, modulus, limbs, n0inv);
        const auto mask = 1ULL << static_cast<usize>(bit);
        if ((exponent & mask) != 0) {
            montgomery_multiply(acc, acc, base_mont, modulus, limbs, n0inv);
        }
    }
    montgomery_multiply(out, acc, one, modulus, limbs, n0inv);
    return true;
}

RsaVerifyResult rsa_verify_pkcs1_v15(const X509Info& key, const u8* signature, usize signature_length,
                                     const HashValue& digest, HashAlgorithm hash_algorithm) {
    if (!signature || !signature_length) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (!digest.size) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u32 modulus[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize limbs = 0;
    usize modulus_bytes = 0;
    if (!load_limbs(key.modulus, key.modulus_length, modulus, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, limbs, modulus_bytes)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto top_limb_bits =
        static_cast<usize>(MINIOS_LIB_PKCS7_RSA_LIMB_BITS) - static_cast<usize>(__builtin_clz(modulus[limbs - 1]));
    const auto modulus_bits = (limbs - 1) * MINIOS_LIB_PKCS7_RSA_LIMB_BITS + top_limb_bits;
    if (modulus_bits < MINIOS_LIB_PKCS7_RSA_MIN_BITS || modulus_bits > MINIOS_LIB_PKCS7_RSA_MAX_BITS) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if ((modulus[0] & 1U) == 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u64 exponent = 0;
    if (!load_exponent(key.exponent, key.exponent_length, exponent)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (signature_length > modulus_bytes) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u8 signature_padded[MINIOS_LIB_PKCS7_RSA_MAX_BYTES]{};
    const auto signature_offset = modulus_bytes - signature_length;
    memcpy(signature_padded + signature_offset, signature, signature_length);
    u32 base[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize base_limbs = 0;
    usize base_bytes = 0;
    if (!load_limbs(signature_padded, modulus_bytes, base, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, base_limbs, base_bytes)) {
        // 零签名（全部为零）不能通过 PKCS#1 填充检查。
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (base_bytes > modulus_bytes) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (base_limbs > limbs) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (limbs_greater_or_equal(base, modulus, limbs)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto n0inv = compute_n0inv(modulus[0]);
    u32 recovered[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    if (!montgomery_power(modulus, limbs, n0inv, base, exponent, recovered)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u8 recovered_bytes[MINIOS_LIB_PKCS7_RSA_MAX_BYTES]{};
    const auto recovered_total = limbs * (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
    for (usize i = 0; i < limbs; ++i) {
        const auto value = recovered[i];
        for (usize byte = 0; byte < (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8); ++byte) {
            recovered_bytes[recovered_total - 1 - (i * (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8) + byte)] =
                static_cast<u8>(value >> (byte * 8));
        }
    }
    u8 expected[MINIOS_LIB_PKCS7_RSA_MAX_BYTES]{};
    const auto expected_offset = recovered_total - modulus_bytes;
    const auto* digest_info = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                  ? MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO
                                  : MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO;
    const auto digest_info_length = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                        ? MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES
                                        : MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES;
    const auto total_expected = digest_info_length + digest.size;
    if (modulus_bytes < total_expected + MINIOS_LIB_PKCS7_RSA_EM_MIN_PADDING + 3) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    usize pos = expected_offset;
    expected[pos++] = 0;
    expected[pos++] = 1;
    const auto padding_end = recovered_total - total_expected - 1;
    while (pos < padding_end) {
        expected[pos++] = MINIOS_LIB_PKCS7_RSA_EM_PADDING_BYTE;
    }
    expected[pos++] = MINIOS_LIB_PKCS7_RSA_EM_SEPARATOR_BYTE;
    memcpy(expected + pos, digest_info, digest_info_length);
    pos += digest_info_length;
    memcpy(expected + pos, digest.bytes, digest.size);
    u8 difference = 0;
    for (usize i = 0; i < recovered_total; ++i) {
        difference |= recovered_bytes[i] ^ expected[i];
    }
    if (difference != 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_OK;
}

bool parse_signer_identifier(const DerTlv& sid, SignerIdentifier& out) {
    if (sid.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return false;
    }
    DerCursor cursor{sid.value, sid.length, 0};
    DerTlv issuer{};
    DerTlv serial{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, issuer)) {
        return false;
    }
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, serial)) {
        return false;
    }
    if (!cursor.empty()) {
        return false;
    }
    out.issuer = issuer.raw;
    out.issuer_length = issuer.raw_length;
    out.serial = serial.value;
    out.serial_length = serial.length;
    return true;
}

bool certificate_matches_issuer_serial(const X509Info& cert, const SignerIdentifier& sid) {
    if (cert.issuer_length != sid.issuer_length) {
        return false;
    }
    if (memcmp(cert.issuer, sid.issuer, cert.issuer_length) != 0) {
        return false;
    }
    return integers_equal(cert.serial, cert.serial_length, sid.serial, sid.serial_length);
}

bool find_included_signer(const Pkcs7Certificate* certs, usize count, const SignerIdentifier& sid, X509Info& signer) {
    for (usize i = 0; i < count; ++i) {
        X509Info candidate{};
        if (!parse_x509(certs[i].der, certs[i].size, candidate)) {
            continue;
        }
        if (certificate_matches_issuer_serial(candidate, sid)) {
            signer = candidate;
            return true;
        }
    }
    return false;
}

bool spki_matches(const X509Info& lhs, const X509Info& rhs) {
    if (lhs.spki_length != rhs.spki_length) {
        return false;
    }
    return memcmp(lhs.spki, rhs.spki, lhs.spki_length) == 0;
}

bool trusted_matches_spki(const Pkcs7Certificate* trusted, usize trusted_count, const X509Info& signer) {
    for (usize i = 0; i < trusted_count; ++i) {
        X509Info candidate{};
        if (!parse_x509(trusted[i].der, trusted[i].size, candidate)) {
            continue;
        }
        if (spki_matches(candidate, signer)) {
            return true;
        }
    }
    return false;
}

bool find_trusted_signer(const Pkcs7Certificate* trusted, usize trusted_count, const SignerIdentifier& sid,
                         X509Info& signer) {
    for (usize i = 0; i < trusted_count; ++i) {
        X509Info candidate{};
        if (!parse_x509(trusted[i].der, trusted[i].size, candidate)) {
            continue;
        }
        if (certificate_matches_issuer_serial(candidate, sid)) {
            signer = candidate;
            return true;
        }
    }
    return false;
}

bool parse_digest_algorithm_set(const DerTlv& set_tlv, const u8* oid, usize oid_length) {
    if (set_tlv.tag != MINIOS_LIB_PKCS7_TAG_SET) {
        return false;
    }
    DerCursor cursor{set_tlv.value, set_tlv.length, 0};
    bool found = false;
    while (!cursor.empty()) {
        DerTlv alg_tlv{};
        if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, alg_tlv)) {
            return false;
        }
        DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
        DerTlv oid_tlv{};
        if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
            return false;
        }
        if (oid_matches(oid_tlv, oid, oid_length)) {
            found = true;
        }
        if (!alg.empty()) {
            if (!cursor_skip_optional_null(alg)) {
                return false;
            }
        }
        if (!alg.empty()) {
            return false;
        }
    }
    return found;
}

bool parse_signed_attributes(HashAlgorithm algorithm, const DerTlv& attrs, const HashValue& content_digest) {
    if (attrs.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        return false;
    }
    DerCursor cursor{attrs.value, attrs.length, 0};
    bool message_digest_seen = false;
    while (!cursor.empty()) {
        DerTlv attribute{};
        if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, attribute)) {
            return false;
        }
        DerCursor attr_cursor{attribute.value, attribute.length, 0};
        DerTlv oid{};
        if (!cursor_expect(attr_cursor, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
            return false;
        }
        DerTlv values{};
        if (!cursor_expect(attr_cursor, MINIOS_LIB_PKCS7_TAG_SET, values)) {
            return false;
        }
        if (!attr_cursor.empty()) {
            return false;
        }
        if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST, sizeof(MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST))) {
            DerCursor vc{values.value, values.length, 0};
            DerTlv digest{};
            if (!cursor_expect(vc, MINIOS_LIB_PKCS7_TAG_OCTET_STRING, digest)) {
                return false;
            }
            if (!vc.empty()) {
                return false;
            }
            if (digest.length != content_digest.size) {
                return false;
            }
            if (memcmp(digest.value, content_digest.bytes, digest.length) != 0) {
                return false;
            }
            message_digest_seen = true;
        } else if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_CONTENT_TYPE, sizeof(MINIOS_LIB_PKCS7_OID_CONTENT_TYPE))) {
            DerCursor vc{values.value, values.length, 0};
            DerTlv content_oid{};
            if (!cursor_expect(vc, MINIOS_LIB_PKCS7_TAG_OID, content_oid)) {
                return false;
            }
            if (!vc.empty()) {
                return false;
            }
            if (!oid_matches(content_oid, MINIOS_LIB_PKCS7_OID_DATA, sizeof(MINIOS_LIB_PKCS7_OID_DATA))) {
                return false;
            }
        }
        (void)algorithm;
    }
    return message_digest_seen;
}

bool parse_algorithm_identifier_oid(const DerTlv& alg_tlv, const u8*& oid, usize& oid_length) {
    if (alg_tlv.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return false;
    }
    DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
    DerTlv oid_tlv{};
    if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
        return false;
    }
    if (!alg.empty()) {
        if (!cursor_skip_optional_null(alg)) {
            return false;
        }
    }
    if (!alg.empty()) {
        return false;
    }
    oid = oid_tlv.value;
    oid_length = oid_tlv.length;
    return true;
}

}  // namespace

bool pkcs7_validate_certificate(const u8* der, usize size) {
    if (!der || !size) {
        return false;
    }
    if (size > MINIOS_LIB_PKCS7_MAX_CERT_BYTES) {
        return false;
    }
    X509Info info{};
    return parse_x509(der, size, info);
}

Pkcs7Result pkcs7_verify_detached(const u8* content, usize content_size, const u8* signature, usize signature_size,
                                  const Pkcs7Certificate* trusted, usize trusted_count) {
    if (!content || !signature) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!signature_size) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!trusted || !trusted_count) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
    }
    if (trusted_count > MINIOS_LIB_PKCS7_MAX_TRUSTED_CERTS) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerCursor outer_cursor{signature, signature_size, 0};
    DerTlv outer{};
    if (!cursor_expect(outer_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, outer)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!outer_cursor.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor content_info{outer.value, outer.length, 0};
    DerTlv content_type{};
    if (!cursor_expect(content_info, MINIOS_LIB_PKCS7_TAG_OID, content_type)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!oid_matches(content_type, MINIOS_LIB_PKCS7_OID_SIGNED_DATA, sizeof(MINIOS_LIB_PKCS7_OID_SIGNED_DATA))) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerTlv signed_wrapper{};
    if (!cursor_expect(content_info, MINIOS_LIB_PKCS7_TAG_CONTEXT_0, signed_wrapper)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!content_info.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor wrapped{signed_wrapper.value, signed_wrapper.length, 0};
    DerTlv signed_data{};
    if (!cursor_expect(wrapped, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signed_data)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!wrapped.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor sd{signed_data.value, signed_data.length, 0};
    DerTlv version{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_INTEGER, version)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv digest_algorithms{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_SET, digest_algorithms)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv encap{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_SEQUENCE, encap)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor encap_cursor{encap.value, encap.length, 0};
    DerTlv encap_type{};
    if (!cursor_expect(encap_cursor, MINIOS_LIB_PKCS7_TAG_OID, encap_type)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!oid_matches(encap_type, MINIOS_LIB_PKCS7_OID_DATA, sizeof(MINIOS_LIB_PKCS7_OID_DATA))) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    if (!encap_cursor.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }

    Pkcs7Certificate included[MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS]{};
    usize included_count = 0;
    DerTlv signer_infos{};
    bool have_signer_infos = false;
    while (!sd.empty()) {
        DerTlv next{};
        if (!cursor_read(sd, next)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
            DerCursor cert_cursor{next.value, next.length, 0};
            while (!cert_cursor.empty()) {
                DerTlv cert_tlv{};
                if (!cursor_expect(cert_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, cert_tlv)) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
                }
                if (included_count >= MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
                }
                included[included_count].der = cert_tlv.raw;
                included[included_count].size = cert_tlv.raw_length;
                ++included_count;
            }
        } else if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_1) {
            // CRL 集合未参与内置签名验证。
        } else if (next.tag == MINIOS_LIB_PKCS7_TAG_SET) {
            signer_infos = next;
            have_signer_infos = true;
            break;
        } else {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    if (!have_signer_infos || !sd.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor signer_set{signer_infos.value, signer_infos.length, 0};
    DerTlv signer_info{};
    if (!cursor_expect(signer_set, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signer_info)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!signer_set.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerCursor si{signer_info.value, signer_info.length, 0};
    DerTlv signer_version{};
    if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_INTEGER, signer_version)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv sid_tlv{};
    if (!cursor_read(si, sid_tlv)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    SignerIdentifier sid{};
    if (!parse_signer_identifier(sid_tlv, sid)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    HashAlgorithm digest_algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    const u8* digest_oid = nullptr;
    usize digest_oid_length = 0;
    if (!parse_hash_algorithm(si, digest_algorithm, digest_oid, digest_oid_length)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    if (!parse_digest_algorithm_set(digest_algorithms, digest_oid, digest_oid_length)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv next{};
    if (!cursor_read(si, next)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    SignedAttrsInfo signed_attrs{};
    if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        signed_attrs.present = true;
        signed_attrs.tlv = next;
        if (!cursor_read(si, next)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    const u8* sig_alg_oid = nullptr;
    usize sig_alg_oid_length = 0;
    if (!parse_algorithm_identifier_oid(next, sig_alg_oid, sig_alg_oid_length)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    bool signature_hash_matches = false;
    const auto rsa_plain = sig_alg_oid_length == sizeof(MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION);
    if (rsa_plain) {
        signature_hash_matches = memcmp(sig_alg_oid, MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION, sig_alg_oid_length) == 0;
    } else if (digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        signature_hash_matches = sig_alg_oid_length == sizeof(MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA) &&
                                 memcmp(sig_alg_oid, MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA, sig_alg_oid_length) == 0;
    } else if (digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512) {
        signature_hash_matches = sig_alg_oid_length == sizeof(MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA) &&
                                 memcmp(sig_alg_oid, MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA, sig_alg_oid_length) == 0;
    }
    if (!signature_hash_matches) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerTlv signature_value{};
    if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_OCTET_STRING, signature_value)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!si.empty()) {
        DerTlv unsigned_attrs{};
        if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_CONTEXT_1, unsigned_attrs)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (!si.empty()) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    const auto content_digest = hash_data(digest_algorithm, content, content_size);
    HashValue signed_digest = content_digest;
    if (signed_attrs.present) {
        if (!parse_signed_attributes(digest_algorithm, signed_attrs.tlv, content_digest)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (!hash_signed_attrs(digest_algorithm, signed_attrs.tlv, signed_digest)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    X509Info signer{};
    bool resolved = false;
    if (included_count) {
        if (find_included_signer(included, included_count, sid, signer)) {
            if (!trusted_matches_spki(trusted, trusted_count, signer)) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
            }
            resolved = true;
        }
    }
    if (!resolved) {
        if (!find_trusted_signer(trusted, trusted_count, sid, signer)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
        }
    }
    const auto rsa_result =
        rsa_verify_pkcs1_v15(signer, signature_value.value, signature_value.length, signed_digest, digest_algorithm);
    if (rsa_result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (rsa_result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
    }
    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
}

}  // namespace lib
