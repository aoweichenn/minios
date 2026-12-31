#pragma once

#include <lib/hash.hpp>
#include <lib/types.hpp>

namespace lib {

constexpr usize MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES = MINIOS_LIB_HASH_SHA256_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES = MINIOS_LIB_HASH_SHA256_BLOCK_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES = 16;
constexpr usize MINIOS_LIB_CRYPTO_AES128_KEY_BYTES = 16;
constexpr usize MINIOS_LIB_CRYPTO_AES128_ROUND_KEY_BYTES = 176;
constexpr u8 MINIOS_LIB_CRYPTO_HMAC_IPAD_BYTE = 0x36;
constexpr u8 MINIOS_LIB_CRYPTO_HMAC_OPAD_BYTE = 0x5c;

struct HmacSha256Context {
    Sha256Context inner{};
    u8 opad[MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES]{};
};

void hmac_sha256_init(HmacSha256Context& context, const u8* key, usize key_length);
void hmac_sha256_update(HmacSha256Context& context, const u8* data, usize length);
void hmac_sha256_final(HmacSha256Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]);
void hmac_sha256(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]);

void aes128_encrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]);
void aes128_decrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]);
// 原地 CBC 变换，输入长度必须为 16 字节倍数；调用者保留原始 IV。
[[nodiscard]] bool aes128_cbc_encrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                                      const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length);
[[nodiscard]] bool aes128_cbc_decrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                                      const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length);

}  // namespace lib
