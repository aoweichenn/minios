#pragma once

#include <lib/types.hpp>

namespace lib {

constexpr usize MINIOS_LIB_HASH_SHA256_BYTES = 32;
constexpr usize MINIOS_LIB_HASH_SHA384_BYTES = 48;
constexpr usize MINIOS_LIB_HASH_SHA512_BYTES = 64;
constexpr usize MINIOS_LIB_HASH_SHA256_BLOCK_BYTES = 64;
constexpr usize MINIOS_LIB_HASH_SHA512_BLOCK_BYTES = 128;

struct Sha256Context {
    u32 state[8]{};
    u64 total_bytes = 0;
    u8 buffer[MINIOS_LIB_HASH_SHA256_BLOCK_BYTES]{};
    usize buffered = 0;
};

struct Sha512Context {
    u64 state[8]{};
    u64 total_bytes = 0;
    u8 buffer[MINIOS_LIB_HASH_SHA512_BLOCK_BYTES]{};
    usize buffered = 0;
};

void sha256_init(Sha256Context& context);
void sha256_update(Sha256Context& context, const u8* data, usize length);
void sha256_final(Sha256Context& context, u8 out[MINIOS_LIB_HASH_SHA256_BYTES]);
// SHA-384 与 SHA-512 共用 64 位状态与 128 字节块，只使用不同 IV 和 48 字节摘要。
void sha384_init(Sha512Context& context);
void sha384_update(Sha512Context& context, const u8* data, usize length);
void sha384_final(Sha512Context& context, u8 out[MINIOS_LIB_HASH_SHA384_BYTES]);
void sha512_init(Sha512Context& context);
void sha512_update(Sha512Context& context, const u8* data, usize length);
void sha512_final(Sha512Context& context, u8 out[MINIOS_LIB_HASH_SHA512_BYTES]);

}  // namespace lib
