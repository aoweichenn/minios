#include <lib/hash.hpp>
#include <lib/string.hpp>

namespace lib {
namespace {
constexpr u32 MINIOS_LIB_HASH_SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

constexpr u64 MINIOS_LIB_HASH_SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

u32 rotate_right32(u32 value, u32 bits) {
    return (value >> bits) | (value << (32U - bits));
}

u64 rotate_right64(u64 value, u32 bits) {
    return (value >> bits) | (value << (64U - bits));
}

void sha256_transform(Sha256Context& context, const u8* block) {
    u32 words[64]{};
    for (usize i = 0; i < 16; ++i) {
        words[i] = (static_cast<u32>(block[i * 4]) << 24) | (static_cast<u32>(block[i * 4 + 1]) << 16) |
                   (static_cast<u32>(block[i * 4 + 2]) << 8) | static_cast<u32>(block[i * 4 + 3]);
    }
    for (usize i = 16; i < 64; ++i) {
        const auto s0 = rotate_right32(words[i - 15], 7) ^ rotate_right32(words[i - 15], 18) ^ (words[i - 15] >> 3);
        const auto s1 = rotate_right32(words[i - 2], 17) ^ rotate_right32(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    auto a = context.state[0];
    auto b = context.state[1];
    auto c = context.state[2];
    auto d = context.state[3];
    auto e = context.state[4];
    auto f = context.state[5];
    auto g = context.state[6];
    auto h = context.state[7];
    for (usize i = 0; i < 64; ++i) {
        const auto s1 = rotate_right32(e, 6) ^ rotate_right32(e, 11) ^ rotate_right32(e, 25);
        const auto choice = (e & f) ^ (~e & g);
        const auto temp1 = h + s1 + choice + MINIOS_LIB_HASH_SHA256_K[i] + words[i];
        const auto s0 = rotate_right32(a, 2) ^ rotate_right32(a, 13) ^ rotate_right32(a, 22);
        const auto majority = (a & b) ^ (a & c) ^ (b & c);
        const auto temp2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    context.state[0] += a;
    context.state[1] += b;
    context.state[2] += c;
    context.state[3] += d;
    context.state[4] += e;
    context.state[5] += f;
    context.state[6] += g;
    context.state[7] += h;
}

void sha512_transform(Sha512Context& context, const u8* block) {
    u64 words[80]{};
    for (usize i = 0; i < 16; ++i) {
        u64 value = 0;
        for (usize j = 0; j < 8; ++j) {
            value = (value << 8) | static_cast<u64>(block[i * 8 + j]);
        }
        words[i] = value;
    }
    for (usize i = 16; i < 80; ++i) {
        const auto s0 = rotate_right64(words[i - 15], 1) ^ rotate_right64(words[i - 15], 8) ^ (words[i - 15] >> 7);
        const auto s1 = rotate_right64(words[i - 2], 19) ^ rotate_right64(words[i - 2], 61) ^ (words[i - 2] >> 6);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    auto a = context.state[0];
    auto b = context.state[1];
    auto c = context.state[2];
    auto d = context.state[3];
    auto e = context.state[4];
    auto f = context.state[5];
    auto g = context.state[6];
    auto h = context.state[7];
    for (usize i = 0; i < 80; ++i) {
        const auto s1 = rotate_right64(e, 14) ^ rotate_right64(e, 18) ^ rotate_right64(e, 41);
        const auto choice = (e & f) ^ (~e & g);
        const auto temp1 = h + s1 + choice + MINIOS_LIB_HASH_SHA512_K[i] + words[i];
        const auto s0 = rotate_right64(a, 28) ^ rotate_right64(a, 34) ^ rotate_right64(a, 39);
        const auto majority = (a & b) ^ (a & c) ^ (b & c);
        const auto temp2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    context.state[0] += a;
    context.state[1] += b;
    context.state[2] += c;
    context.state[3] += d;
    context.state[4] += e;
    context.state[5] += f;
    context.state[6] += g;
    context.state[7] += h;
}

void append_be32(u8* out, u32 value) {
    out[0] = static_cast<u8>(value >> 24);
    out[1] = static_cast<u8>(value >> 16);
    out[2] = static_cast<u8>(value >> 8);
    out[3] = static_cast<u8>(value);
}

void append_be64(u8* out, u64 value) {
    for (usize i = 0; i < 8; ++i) {
        out[i] = static_cast<u8>(value >> (56U - i * 8));
    }
}

}  // namespace

void sha256_init(Sha256Context& context) {
    context.state[0] = 0x6a09e667U;
    context.state[1] = 0xbb67ae85U;
    context.state[2] = 0x3c6ef372U;
    context.state[3] = 0xa54ff53aU;
    context.state[4] = 0x510e527fU;
    context.state[5] = 0x9b05688cU;
    context.state[6] = 0x1f83d9abU;
    context.state[7] = 0x5be0cd19U;
    context.total_bytes = 0;
    context.buffered = 0;
}

void sha256_update(Sha256Context& context, const u8* data, usize length) {
    if (!data || !length) {
        return;
    }
    context.total_bytes += length;
    usize offset = 0;
    if (context.buffered) {
        const auto needed = MINIOS_LIB_HASH_SHA256_BLOCK_BYTES - context.buffered;
        const auto take = length < needed ? length : needed;
        memcpy(context.buffer + context.buffered, data, take);
        context.buffered += take;
        offset += take;
        if (context.buffered == MINIOS_LIB_HASH_SHA256_BLOCK_BYTES) {
            sha256_transform(context, context.buffer);
            context.buffered = 0;
        }
    }
    while (offset + MINIOS_LIB_HASH_SHA256_BLOCK_BYTES <= length) {
        sha256_transform(context, data + offset);
        offset += MINIOS_LIB_HASH_SHA256_BLOCK_BYTES;
    }
    if (offset < length) {
        const auto left = length - offset;
        memcpy(context.buffer, data + offset, left);
        context.buffered = left;
    }
}

void sha256_final(Sha256Context& context, u8 out[MINIOS_LIB_HASH_SHA256_BYTES]) {
    const auto bits = context.total_bytes * 8ULL;
    context.buffer[context.buffered++] = 0x80;
    if (context.buffered > MINIOS_LIB_HASH_SHA256_BLOCK_BYTES - 8) {
        while (context.buffered < MINIOS_LIB_HASH_SHA256_BLOCK_BYTES) {
            context.buffer[context.buffered++] = 0;
        }
        sha256_transform(context, context.buffer);
        context.buffered = 0;
    }
    while (context.buffered < MINIOS_LIB_HASH_SHA256_BLOCK_BYTES - 8) {
        context.buffer[context.buffered++] = 0;
    }
    append_be64(context.buffer + context.buffered, bits);
    sha256_transform(context, context.buffer);
    for (usize i = 0; i < 8; ++i) {
        append_be32(out + i * 4, context.state[i]);
    }
}

void sha512_init(Sha512Context& context) {
    context.state[0] = 0x6a09e667f3bcc908ULL;
    context.state[1] = 0xbb67ae8584caa73bULL;
    context.state[2] = 0x3c6ef372fe94f82bULL;
    context.state[3] = 0xa54ff53a5f1d36f1ULL;
    context.state[4] = 0x510e527fade682d1ULL;
    context.state[5] = 0x9b05688c2b3e6c1fULL;
    context.state[6] = 0x1f83d9abfb41bd6bULL;
    context.state[7] = 0x5be0cd19137e2179ULL;
    context.total_bytes = 0;
    context.buffered = 0;
}

void sha512_update(Sha512Context& context, const u8* data, usize length) {
    if (!data || !length) {
        return;
    }
    context.total_bytes += length;
    usize offset = 0;
    if (context.buffered) {
        const auto needed = MINIOS_LIB_HASH_SHA512_BLOCK_BYTES - context.buffered;
        const auto take = length < needed ? length : needed;
        memcpy(context.buffer + context.buffered, data, take);
        context.buffered += take;
        offset += take;
        if (context.buffered == MINIOS_LIB_HASH_SHA512_BLOCK_BYTES) {
            sha512_transform(context, context.buffer);
            context.buffered = 0;
        }
    }
    while (offset + MINIOS_LIB_HASH_SHA512_BLOCK_BYTES <= length) {
        sha512_transform(context, data + offset);
        offset += MINIOS_LIB_HASH_SHA512_BLOCK_BYTES;
    }
    if (offset < length) {
        const auto left = length - offset;
        memcpy(context.buffer, data + offset, left);
        context.buffered = left;
    }
}

void sha512_finalize(Sha512Context& context, u8* out, usize words) {
    const auto bits = context.total_bytes * 8ULL;
    context.buffer[context.buffered++] = 0x80;
    if (context.buffered > MINIOS_LIB_HASH_SHA512_BLOCK_BYTES - 16) {
        while (context.buffered < MINIOS_LIB_HASH_SHA512_BLOCK_BYTES) {
            context.buffer[context.buffered++] = 0;
        }
        sha512_transform(context, context.buffer);
        context.buffered = 0;
    }
    while (context.buffered < MINIOS_LIB_HASH_SHA512_BLOCK_BYTES - 16) {
        context.buffer[context.buffered++] = 0;
    }
    append_be64(context.buffer + context.buffered, 0);
    append_be64(context.buffer + context.buffered + 8, bits);
    sha512_transform(context, context.buffer);
    for (usize i = 0; i < words; ++i) {
        append_be64(out + i * 8, context.state[i]);
    }
}

void sha512_final(Sha512Context& context, u8 out[MINIOS_LIB_HASH_SHA512_BYTES]) {
    sha512_finalize(context, out, 8);
}

void sha384_init(Sha512Context& context) {
    context.state[0] = 0xcbbb9d5dc1059ed8ULL;
    context.state[1] = 0x629a292a367cd507ULL;
    context.state[2] = 0x9159015a3070dd17ULL;
    context.state[3] = 0x152fecd8f70e5939ULL;
    context.state[4] = 0x67332667ffc00b31ULL;
    context.state[5] = 0x8eb44a8768581511ULL;
    context.state[6] = 0xdb0c2e0d64f98fa7ULL;
    context.state[7] = 0x47b5481dbefa4fa4ULL;
    context.total_bytes = 0;
    context.buffered = 0;
}

void sha384_update(Sha512Context& context, const u8* data, usize length) {
    sha512_update(context, data, length);
}

void sha384_final(Sha512Context& context, u8 out[MINIOS_LIB_HASH_SHA384_BYTES]) {
    sha512_finalize(context, out, 6);
}

}  // namespace lib
