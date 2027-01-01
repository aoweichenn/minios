#include <lib/crypto.hpp>
#include <lib/string.hpp>

namespace lib {
namespace {

constexpr usize MINIOS_LIB_CRYPTO_AES_BLOCK_WORDS = 4;
constexpr usize MINIOS_LIB_CRYPTO_AES_WORD_BYTES = 4;
constexpr usize MINIOS_LIB_CRYPTO_AES_ROW_BYTES = 4;
constexpr usize MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES = 4;
constexpr usize MINIOS_LIB_CRYPTO_AES_MAX_ROUNDS = 14;
constexpr usize MINIOS_LIB_CRYPTO_AES_SCHEDULE_WORDS_MAX =
    MINIOS_LIB_CRYPTO_AES_BLOCK_WORDS * (MINIOS_LIB_CRYPTO_AES_MAX_ROUNDS + 1);
constexpr u8 MINIOS_LIB_CRYPTO_AES_GF_POLY = 0x1b;
constexpr u8 MINIOS_LIB_CRYPTO_AES_GF_HIGH_BIT = 0x80;
constexpr u8 MINIOS_LIB_CRYPTO_AES_RCON[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

constexpr u8 MINIOS_LIB_CRYPTO_AES_FORWARD_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};
constexpr u8 MINIOS_LIB_CRYPTO_AES_INVERSE_SBOX[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39,
    0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2,
    0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76,
    0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc,
    0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d,
    0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c,
    0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41, 0x4f,
    0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
    0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62,
    0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd,
    0x5a, 0xf4, 0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f, 0x60,
    0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
    0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6,
    0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

u8 aes_xtime(u8 value) {
    const auto high = static_cast<u8>(value & MINIOS_LIB_CRYPTO_AES_GF_HIGH_BIT);
    auto result = static_cast<u8>(value << 1);
    if (high) {
        result ^= MINIOS_LIB_CRYPTO_AES_GF_POLY;
    }
    return result;
}

void aes_sub_word(const u8* input, u8* output) {
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_WORDS; ++i) {
        output[i] = MINIOS_LIB_CRYPTO_AES_FORWARD_SBOX[input[i]];
    }
}

void aes_rot_sub_word(const u8* input, u8* output) {
    const u8 rotated[MINIOS_LIB_CRYPTO_AES_BLOCK_WORDS] = {input[1], input[2], input[3], input[0]};
    aes_sub_word(rotated, output);
}

bool aes_key_schedule_parameters(usize key_length, usize& key_words, usize& rounds) {
    if (key_length == MINIOS_LIB_CRYPTO_AES128_KEY_BYTES) {
        key_words = 4;
        rounds = 10;
        return true;
    }
    if (key_length == MINIOS_LIB_CRYPTO_AES192_KEY_BYTES) {
        key_words = 6;
        rounds = 12;
        return true;
    }
    if (key_length == MINIOS_LIB_CRYPTO_AES256_KEY_BYTES) {
        key_words = 8;
        rounds = 14;
        return true;
    }
    return false;
}

void aes_expand_key(const u8* key, usize key_length, u8 round_keys[MINIOS_LIB_CRYPTO_AES_MAX_ROUND_KEY_BYTES],
                    usize& rounds) {
    usize key_words = 0;
    if (!aes_key_schedule_parameters(key_length, key_words, rounds)) {
        return;
    }
    memcpy(round_keys, key, key_length);
    const auto total_words = MINIOS_LIB_CRYPTO_AES_BLOCK_WORDS * (rounds + 1);
    for (usize word = key_words; word < total_words; ++word) {
        const auto previous = (word - 1) * MINIOS_LIB_CRYPTO_AES_WORD_BYTES;
        u8 temp[MINIOS_LIB_CRYPTO_AES_WORD_BYTES] = {};
        memcpy(temp, round_keys + previous, MINIOS_LIB_CRYPTO_AES_WORD_BYTES);
        if ((word % key_words) == 0) {
            u8 substituted[MINIOS_LIB_CRYPTO_AES_WORD_BYTES] = {};
            aes_rot_sub_word(temp, substituted);
            for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_WORD_BYTES; ++i) {
                temp[i] = substituted[i];
            }
            temp[0] ^= MINIOS_LIB_CRYPTO_AES_RCON[word / key_words - 1];
        } else if (key_words > 6 && (word % key_words) == 4) {
            u8 substituted[MINIOS_LIB_CRYPTO_AES_WORD_BYTES] = {};
            aes_sub_word(temp, substituted);
            for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_WORD_BYTES; ++i) {
                temp[i] = substituted[i];
            }
        }
        const auto offset = word * MINIOS_LIB_CRYPTO_AES_WORD_BYTES;
        const auto source = (word - key_words) * MINIOS_LIB_CRYPTO_AES_WORD_BYTES;
        for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_WORD_BYTES; ++i) {
            round_keys[offset + i] = static_cast<u8>(round_keys[source + i] ^ temp[i]);
        }
    }
}

void aes_add_round_key(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                       const u8 round_keys[MINIOS_LIB_CRYPTO_AES_MAX_ROUND_KEY_BYTES], usize round) {
    const auto offset = round * MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES; ++i) {
        state[i] ^= round_keys[offset + i];
    }
}

void aes_sub_bytes(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES; ++i) {
        state[i] = MINIOS_LIB_CRYPTO_AES_FORWARD_SBOX[state[i]];
    }
}

void aes_inv_sub_bytes(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES; ++i) {
        state[i] = MINIOS_LIB_CRYPTO_AES_INVERSE_SBOX[state[i]];
    }
}

void aes_shift_rows(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    u8 copy[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(copy, state, MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    for (usize row = 0; row < MINIOS_LIB_CRYPTO_AES_ROW_BYTES; ++row) {
        for (usize column = 0; column < MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES; ++column) {
            const auto source_column = (column + row) % MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES;
            state[row + column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES] =
                copy[row + source_column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES];
        }
    }
}

void aes_inv_shift_rows(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    u8 copy[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(copy, state, MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    for (usize row = 0; row < MINIOS_LIB_CRYPTO_AES_ROW_BYTES; ++row) {
        for (usize column = 0; column < MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES; ++column) {
            const auto source_column =
                (column + MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES - row) % MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES;
            state[row + column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES] =
                copy[row + source_column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES];
        }
    }
}

void aes_mix_columns(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    for (usize column = 0; column < MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES; ++column) {
        const auto offset = column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES;
        const u8 a = state[offset];
        const u8 b = state[offset + 1];
        const u8 c = state[offset + 2];
        const u8 d = state[offset + 3];
        const u8 mixed = static_cast<u8>(a ^ b ^ c ^ d);
        state[offset] = static_cast<u8>(a ^ mixed ^ aes_xtime(static_cast<u8>(a ^ b)));
        state[offset + 1] = static_cast<u8>(b ^ mixed ^ aes_xtime(static_cast<u8>(b ^ c)));
        state[offset + 2] = static_cast<u8>(c ^ mixed ^ aes_xtime(static_cast<u8>(c ^ d)));
        state[offset + 3] = static_cast<u8>(d ^ mixed ^ aes_xtime(static_cast<u8>(d ^ a)));
    }
}

void aes_inv_mix_columns(u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    for (usize column = 0; column < MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES; ++column) {
        const auto offset = column * MINIOS_LIB_CRYPTO_AES_COLUMN_BYTES;
        const u8 a = state[offset];
        const u8 b = state[offset + 1];
        const u8 c = state[offset + 2];
        const u8 d = state[offset + 3];
        const u8 a2 = aes_xtime(a);
        const u8 b2 = aes_xtime(b);
        const u8 c2 = aes_xtime(c);
        const u8 d2 = aes_xtime(d);
        const u8 a4 = aes_xtime(a2);
        const u8 b4 = aes_xtime(b2);
        const u8 c4 = aes_xtime(c2);
        const u8 d4 = aes_xtime(d2);
        const u8 a8 = aes_xtime(a4);
        const u8 b8 = aes_xtime(b4);
        const u8 c8 = aes_xtime(c4);
        const u8 d8 = aes_xtime(d4);
        const u8 a9 = static_cast<u8>(a8 ^ a);
        const u8 b9 = static_cast<u8>(b8 ^ b);
        const u8 c9 = static_cast<u8>(c8 ^ c);
        const u8 d9 = static_cast<u8>(d8 ^ d);
        const u8 a11 = static_cast<u8>(a8 ^ a2 ^ a);
        const u8 b11 = static_cast<u8>(b8 ^ b2 ^ b);
        const u8 c11 = static_cast<u8>(c8 ^ c2 ^ c);
        const u8 d11 = static_cast<u8>(d8 ^ d2 ^ d);
        const u8 a13 = static_cast<u8>(a8 ^ a4 ^ a);
        const u8 b13 = static_cast<u8>(b8 ^ b4 ^ b);
        const u8 c13 = static_cast<u8>(c8 ^ c4 ^ c);
        const u8 d13 = static_cast<u8>(d8 ^ d4 ^ d);
        const u8 a14 = static_cast<u8>(a8 ^ a4 ^ a2);
        const u8 b14 = static_cast<u8>(b8 ^ b4 ^ b2);
        const u8 c14 = static_cast<u8>(c8 ^ c4 ^ c2);
        const u8 d14 = static_cast<u8>(d8 ^ d4 ^ d2);
        state[offset] = static_cast<u8>(a14 ^ b11 ^ c13 ^ d9);
        state[offset + 1] = static_cast<u8>(a9 ^ b14 ^ c11 ^ d13);
        state[offset + 2] = static_cast<u8>(a13 ^ b9 ^ c14 ^ d11);
        state[offset + 3] = static_cast<u8>(a11 ^ b13 ^ c9 ^ d14);
    }
}

bool aes_crypt_block(const u8* key, usize key_length, const u8 input[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                     u8 output[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES], bool decrypt) {
    if (!key || !input) {
        return false;
    }
    if (!output) {
        return false;
    }
    u8 round_keys[MINIOS_LIB_CRYPTO_AES_MAX_ROUND_KEY_BYTES] = {};
    usize key_words = 0;
    usize rounds = 0;
    if (!aes_key_schedule_parameters(key_length, key_words, rounds)) {
        return false;
    }
    aes_expand_key(key, key_length, round_keys, rounds);
    u8 state[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(state, input, MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    if (decrypt) {
        aes_add_round_key(state, round_keys, rounds);
        for (usize round = rounds - 1; round > 0; --round) {
            aes_inv_shift_rows(state);
            aes_inv_sub_bytes(state);
            aes_add_round_key(state, round_keys, round);
            aes_inv_mix_columns(state);
        }
        aes_inv_shift_rows(state);
        aes_inv_sub_bytes(state);
        aes_add_round_key(state, round_keys, 0);
    } else {
        aes_add_round_key(state, round_keys, 0);
        for (usize round = 1; round < rounds; ++round) {
            aes_sub_bytes(state);
            aes_shift_rows(state);
            aes_mix_columns(state);
            aes_add_round_key(state, round_keys, round);
        }
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_add_round_key(state, round_keys, rounds);
    }
    memcpy(output, state, MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    return true;
}

}  // namespace

void hmac_sha256_init(HmacSha256Context& context, const u8* key, usize key_length) {
    u8 normalized[MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES] = {};
    if (key_length > MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES) {
        Sha256Context digest_context{};
        sha256_init(digest_context);
        sha256_update(digest_context, key, key_length);
        sha256_final(digest_context, normalized);
    } else if (key_length) {
        memcpy(normalized, key, key_length);
    }
    u8 inner_pad[MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES] = {};
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES; ++i) {
        inner_pad[i] = static_cast<u8>(normalized[i] ^ MINIOS_LIB_CRYPTO_HMAC_IPAD_BYTE);
        context.opad[i] = static_cast<u8>(normalized[i] ^ MINIOS_LIB_CRYPTO_HMAC_OPAD_BYTE);
    }
    sha256_init(context.inner);
    sha256_update(context.inner, inner_pad, MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES);
    erase_bytes(normalized, sizeof(normalized));
    erase_bytes(inner_pad, sizeof(inner_pad));
}

void hmac_sha256_update(HmacSha256Context& context, const u8* data, usize length) {
    if (length) {
        sha256_update(context.inner, data, length);
    }
}

void hmac_sha256_final(HmacSha256Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]) {
    u8 inner_digest[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES] = {};
    sha256_final(context.inner, inner_digest);
    Sha256Context outer{};
    sha256_init(outer);
    sha256_update(outer, context.opad, MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES);
    sha256_update(outer, inner_digest, sizeof(inner_digest));
    sha256_final(outer, out);
    erase_bytes(inner_digest, sizeof(inner_digest));
    erase_bytes(&outer, sizeof(outer));
}

void hmac_sha256(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]) {
    HmacSha256Context context{};
    hmac_sha256_init(context, key, key_length);
    hmac_sha256_update(context, data, length);
    hmac_sha256_final(context, out);
}

namespace {

void hmac_sha512_init_common(HmacSha512Context& context, const u8* key, usize key_length, bool sha384) {
    u8 normalized[MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES] = {};
    if (key_length > MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES) {
        Sha512Context digest_context{};
        if (sha384) {
            sha384_init(digest_context);
            sha384_update(digest_context, key, key_length);
            sha384_final(digest_context, normalized);
        } else {
            sha512_init(digest_context);
            sha512_update(digest_context, key, key_length);
            sha512_final(digest_context, normalized);
        }
    } else if (key_length) {
        memcpy(normalized, key, key_length);
    }
    u8 inner_pad[MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES] = {};
    for (usize i = 0; i < MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES; ++i) {
        inner_pad[i] = static_cast<u8>(normalized[i] ^ MINIOS_LIB_CRYPTO_HMAC_IPAD_BYTE);
        context.opad[i] = static_cast<u8>(normalized[i] ^ MINIOS_LIB_CRYPTO_HMAC_OPAD_BYTE);
    }
    if (sha384) {
        sha384_init(context.inner);
    } else {
        sha512_init(context.inner);
    }
    sha512_update(context.inner, inner_pad, MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES);
}

void hmac_sha512_final_common(HmacSha512Context& context, u8* out, usize digest_bytes, bool sha384) {
    u8 inner_digest[MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES] = {};
    if (sha384) {
        sha384_final(context.inner, inner_digest);
    } else {
        sha512_final(context.inner, inner_digest);
    }
    Sha512Context outer{};
    if (sha384) {
        sha384_init(outer);
    } else {
        sha512_init(outer);
    }
    sha512_update(outer, context.opad, MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES);
    sha512_update(outer, inner_digest, digest_bytes);
    if (sha384) {
        sha384_final(outer, out);
    } else {
        sha512_final(outer, out);
    }
}

}  // namespace

void hmac_sha512_init(HmacSha512Context& context, const u8* key, usize key_length) {
    hmac_sha512_init_common(context, key, key_length, false);
}

void hmac_sha384_init(HmacSha512Context& context, const u8* key, usize key_length) {
    hmac_sha512_init_common(context, key, key_length, true);
}

void hmac_sha512_update(HmacSha512Context& context, const u8* data, usize length) {
    if (length) {
        sha512_update(context.inner, data, length);
    }
}

void hmac_sha384_update(HmacSha512Context& context, const u8* data, usize length) {
    if (length) {
        sha384_update(context.inner, data, length);
    }
}

void hmac_sha512_final(HmacSha512Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES]) {
    hmac_sha512_final_common(context, out, MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES, false);
}

void hmac_sha384_final(HmacSha512Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES]) {
    hmac_sha512_final_common(context, out, MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES, true);
}

void hmac_sha512(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES]) {
    HmacSha512Context context{};
    hmac_sha512_init(context, key, key_length);
    hmac_sha512_update(context, data, length);
    hmac_sha512_final(context, out);
}

void hmac_sha384(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES]) {
    HmacSha512Context context{};
    hmac_sha384_init(context, key, key_length);
    hmac_sha384_update(context, data, length);
    hmac_sha384_final(context, out);
}

void aes_encrypt_block(const u8* key, usize key_length, const u8 input[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                       u8 output[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    (void)aes_crypt_block(key, key_length, input, output, false);
}

void aes_decrypt_block(const u8* key, usize key_length, const u8 input[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                       u8 output[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]) {
    (void)aes_crypt_block(key, key_length, input, output, true);
}

namespace {
constexpr usize MINIOS_LIB_CRYPTO_CTR_COUNTER_BYTES = sizeof(u32);
constexpr u64 MINIOS_LIB_CRYPTO_CTR_MAX_BYTES = static_cast<u64>(UINT32_MAX) * MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
static_assert(MINIOS_LIB_CRYPTO_CTR_SALT_BYTES + MINIOS_LIB_CRYPTO_CTR_IV_BYTES + MINIOS_LIB_CRYPTO_CTR_COUNTER_BYTES ==
              MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);

bool valid_ctr_material(usize material_bytes) {
    if (material_bytes < MINIOS_LIB_CRYPTO_CTR_SALT_BYTES) {
        return false;
    }
    const auto key_bytes = material_bytes - MINIOS_LIB_CRYPTO_CTR_SALT_BYTES;
    usize words = 0;
    usize rounds = 0;
    return aes_key_schedule_parameters(key_bytes, words, rounds);
}

void init_counter(u8* counter, const u8* material, usize key_bytes, const u8* iv) {
    memcpy(counter, material + key_bytes, MINIOS_LIB_CRYPTO_CTR_SALT_BYTES);
    memcpy(counter + MINIOS_LIB_CRYPTO_CTR_SALT_BYTES, iv, MINIOS_LIB_CRYPTO_CTR_IV_BYTES);
}

void transform_ctr(const u8* material, usize material_bytes, const u8* iv, u8* data, usize length, u32 block) {
    const auto key_bytes = material_bytes - MINIOS_LIB_CRYPTO_CTR_SALT_BYTES;
    u8 counter[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    init_counter(counter, material, key_bytes, iv);
    while (length) {
        ++block;
        for (usize byte = 0; byte < MINIOS_LIB_CRYPTO_CTR_COUNTER_BYTES; ++byte) {
            counter[sizeof(counter) - 1 - byte] = static_cast<u8>(block >> (byte * __CHAR_BIT__));
        }
        u8 stream[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
        aes_encrypt_block(material, key_bytes, counter, stream);
        const auto take = length < sizeof(stream) ? length : sizeof(stream);
        for (usize i = 0; i < take; ++i) {
            data[i] ^= stream[i];
        }
        data += take;
        length -= take;
    }
}

struct GhashBlock {
    u64 high = 0;
    u64 low = 0;
};

// NIST SP 800-38D, algorithm 1. Consume the most significant bit first;
// the reduction and accumulation use masks, with a fixed number of steps.
GhashBlock ghash_multiply(GhashBlock input, GhashBlock factor) {
    constexpr u64 MINIOS_LIB_CRYPTO_GHASH_REDUCTION = 0xe100000000000000ULL;
    constexpr usize MINIOS_LIB_CRYPTO_GHASH_BLOCK_BITS = MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES * __CHAR_BIT__;
    constexpr usize MINIOS_LIB_CRYPTO_GHASH_TOP_BIT = sizeof(u64) * __CHAR_BIT__ - 1;
    GhashBlock result{};
    for (usize bit = 0; bit < MINIOS_LIB_CRYPTO_GHASH_BLOCK_BITS; ++bit) {
        const auto mask = u64{0} - (input.high >> MINIOS_LIB_CRYPTO_GHASH_TOP_BIT);
        result.high ^= factor.high & mask;
        result.low ^= factor.low & mask;
        input.high = (input.high << 1) | (input.low >> MINIOS_LIB_CRYPTO_GHASH_TOP_BIT);
        input.low <<= 1;
        const auto reduce = u64{0} - (factor.low & 1);
        factor.low = (factor.low >> 1) | (factor.high << MINIOS_LIB_CRYPTO_GHASH_TOP_BIT);
        factor.high = (factor.high >> 1) ^ (reduce & MINIOS_LIB_CRYPTO_GHASH_REDUCTION);
    }
    return result;
}

u64 ghash_word(const u8* bytes) {
    u64 value = 0;
    for (usize index = 0; index < sizeof(value); ++index) {
        value = (value << __CHAR_BIT__) | bytes[index];
    }
    return value;
}

void ghash_update(GhashBlock& state, GhashBlock factor, const u8* data, usize length) {
    while (length) {
        u8 block[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
        const auto take = length < sizeof(block) ? length : sizeof(block);
        memcpy(block, data, take);
        state.high ^= ghash_word(block);
        state.low ^= ghash_word(block + sizeof(u64));
        state = ghash_multiply(state, factor);
        data += take;
        length -= take;
    }
}

bool valid_gcm_packet(const EspGcmPacket& packet, usize tag_bytes) {
    constexpr usize MINIOS_LIB_CRYPTO_GCM_SPI_BYTES = sizeof(u32);
    constexpr usize MINIOS_LIB_CRYPTO_GCM_AAD_BYTES = MINIOS_LIB_CRYPTO_GCM_SPI_BYTES + sizeof(u32);
    constexpr usize MINIOS_LIB_CRYPTO_GCM_ESN_AAD_BYTES = MINIOS_LIB_CRYPTO_GCM_SPI_BYTES + sizeof(u64);
    if (!packet.material || !packet.iv) {
        return false;
    }
    if (!packet.aad || !packet.data) {
        return false;
    }
    if (packet.aad_bytes != MINIOS_LIB_CRYPTO_GCM_AAD_BYTES &&
        packet.aad_bytes != MINIOS_LIB_CRYPTO_GCM_ESN_AAD_BYTES) {
        return false;
    }
    if (!EspGcmPacket::valid_tag_size(tag_bytes)) {
        return false;
    }
    return valid_ctr_material(packet.material_bytes) &&
           packet.data_bytes <= MINIOS_LIB_CRYPTO_CTR_MAX_BYTES - MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
}

void gcm_tag(const EspGcmPacket& packet, u8* tag) {
    const auto key_bytes = packet.material_bytes - MINIOS_LIB_CRYPTO_CTR_SALT_BYTES;
    u8 block[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    aes_encrypt_block(packet.material, key_bytes, block, block);
    const GhashBlock factor{ghash_word(block), ghash_word(block + sizeof(u64))};
    GhashBlock state{};
    ghash_update(state, factor, packet.aad, packet.aad_bytes);
    ghash_update(state, factor, packet.data, packet.data_bytes);
    state.high ^= packet.aad_bytes * __CHAR_BIT__;
    state.low ^= packet.data_bytes * __CHAR_BIT__;
    state = ghash_multiply(state, factor);

    u8 initial[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    init_counter(initial, packet.material, key_bytes, packet.iv);
    initial[sizeof(initial) - 1] = 1;
    aes_encrypt_block(packet.material, key_bytes, initial, tag);
    for (usize index = 0; index < sizeof(u64); ++index) {
        const auto shift = (sizeof(u64) - index - 1) * __CHAR_BIT__;
        tag[index] ^= static_cast<u8>(state.high >> shift);
        tag[index + sizeof(u64)] ^= static_cast<u8>(state.low >> shift);
    }
}
}  // namespace

bool aes_ctr_rfc3686(const u8* material, usize material_bytes, const u8 iv[MINIOS_LIB_CRYPTO_CTR_IV_BYTES], u8* data,
                     usize length) {
    if (!material || !iv) {
        return false;
    }
    if (!data || length > MINIOS_LIB_CRYPTO_CTR_MAX_BYTES) {
        return false;
    }
    if (!valid_ctr_material(material_bytes)) {
        return false;
    }
    transform_ctr(material, material_bytes, iv, data, length, 0);
    return true;
}

bool EspGcmPacket::seal(u8* tag, usize tag_bytes) const {
    if (!tag || !valid_gcm_packet(*this, tag_bytes)) {
        return false;
    }
    transform_ctr(this->material, this->material_bytes, this->iv, this->data, this->data_bytes, 1);
    u8 digest[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    gcm_tag(*this, digest);
    memcpy(tag, digest, tag_bytes);
    return true;
}

bool EspGcmPacket::open(const u8* tag, usize tag_bytes) const {
    if (!tag || !valid_gcm_packet(*this, tag_bytes)) {
        return false;
    }
    u8 digest[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    gcm_tag(*this, digest);
    u8 difference = 0;
    for (usize index = 0; index < tag_bytes; ++index) {
        difference |= digest[index] ^ tag[index];
    }
    if (difference) {
        return false;
    }
    transform_ctr(this->material, this->material_bytes, this->iv, this->data, this->data_bytes, 1);
    return true;
}

bool aes_cbc_encrypt(const u8* key, usize key_length, const u8 iv[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES], u8* data,
                     usize length) {
    usize key_words = 0;
    usize rounds = 0;
    if (!key || !iv) {
        return false;
    }
    if (!data) {
        return false;
    }
    if (!aes_key_schedule_parameters(key_length, key_words, rounds)) {
        return false;
    }
    if ((length % MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES) != 0) {
        return false;
    }
    u8 chain[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(chain, iv, sizeof(chain));
    for (usize offset = 0; offset < length; offset += MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES) {
        for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES; ++i) {
            data[offset + i] ^= chain[i];
        }
        u8 encrypted[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
        if (!aes_crypt_block(key, key_length, data + offset, encrypted, false)) {
            return false;
        }
        memcpy(data + offset, encrypted, sizeof(encrypted));
        memcpy(chain, encrypted, sizeof(chain));
    }
    return true;
}

bool aes_cbc_decrypt(const u8* key, usize key_length, const u8 iv[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES], u8* data,
                     usize length) {
    usize key_words = 0;
    usize rounds = 0;
    if (!key || !iv) {
        return false;
    }
    if (!data) {
        return false;
    }
    if (!aes_key_schedule_parameters(key_length, key_words, rounds)) {
        return false;
    }
    if ((length % MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES) != 0) {
        return false;
    }
    u8 chain[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
    memcpy(chain, iv, sizeof(chain));
    for (usize offset = 0; offset < length; offset += MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES) {
        u8 ciphertext[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
        memcpy(ciphertext, data + offset, sizeof(ciphertext));
        u8 decrypted[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES] = {};
        if (!aes_crypt_block(key, key_length, ciphertext, decrypted, true)) {
            return false;
        }
        for (usize i = 0; i < MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES; ++i) {
            data[offset + i] = static_cast<u8>(decrypted[i] ^ chain[i]);
        }
        memcpy(chain, ciphertext, sizeof(chain));
    }
    return true;
}

void aes128_encrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]) {
    aes_encrypt_block(key, MINIOS_LIB_CRYPTO_AES128_KEY_BYTES, input, output);
}

void aes128_decrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]) {
    aes_decrypt_block(key, MINIOS_LIB_CRYPTO_AES128_KEY_BYTES, input, output);
}

bool aes128_cbc_encrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                        const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length) {
    return aes_cbc_encrypt(key, MINIOS_LIB_CRYPTO_AES128_KEY_BYTES, iv, data, length);
}

bool aes128_cbc_decrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                        const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length) {
    return aes_cbc_decrypt(key, MINIOS_LIB_CRYPTO_AES128_KEY_BYTES, iv, data, length);
}

}  // namespace lib
