#pragma once

#include <lib/hash.hpp>
#include <lib/types.hpp>

namespace lib {

constexpr usize MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES = MINIOS_LIB_HASH_SHA256_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES = MINIOS_LIB_HASH_SHA384_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES = MINIOS_LIB_HASH_SHA512_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES = MINIOS_LIB_HASH_SHA256_BLOCK_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES = MINIOS_LIB_HASH_SHA512_BLOCK_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES = 16;
constexpr usize MINIOS_LIB_CRYPTO_AES128_KEY_BYTES = 16;
constexpr usize MINIOS_LIB_CRYPTO_AES192_KEY_BYTES = 24;
constexpr usize MINIOS_LIB_CRYPTO_AES256_KEY_BYTES = 32;
constexpr usize MINIOS_LIB_CRYPTO_AES_MAX_KEY_BYTES = 32;
constexpr usize MINIOS_LIB_CRYPTO_CTR_SALT_BYTES = 4;
constexpr usize MINIOS_LIB_CRYPTO_CTR_IV_BYTES = 8;
constexpr usize MINIOS_LIB_CRYPTO_GCM_TAG_SHORT_BYTES = 8;
constexpr usize MINIOS_LIB_CRYPTO_GCM_TAG_MEDIUM_BYTES = 12;
constexpr usize MINIOS_LIB_CRYPTO_GCM_TAG_FULL_BYTES = 16;
constexpr usize MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES = MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
constexpr usize MINIOS_LIB_CRYPTO_AES128_ROUND_KEY_BYTES = 176;
constexpr usize MINIOS_LIB_CRYPTO_AES_MAX_ROUND_KEY_BYTES = 240;
constexpr u8 MINIOS_LIB_CRYPTO_HMAC_IPAD_BYTE = 0x36;
constexpr u8 MINIOS_LIB_CRYPTO_HMAC_OPAD_BYTE = 0x5c;

struct HmacSha256Context {
    Sha256Context inner{};
    u8 opad[MINIOS_LIB_CRYPTO_HMAC_BLOCK_BYTES]{};
};

struct HmacSha512Context {
    Sha512Context inner{};
    u8 opad[MINIOS_LIB_CRYPTO_HMAC_SHA512_BLOCK_BYTES]{};
};

void hmac_sha256_init(HmacSha256Context& context, const u8* key, usize key_length);
void hmac_sha256_update(HmacSha256Context& context, const u8* data, usize length);
void hmac_sha256_final(HmacSha256Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]);
void hmac_sha256(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]);

void hmac_sha512_init(HmacSha512Context& context, const u8* key, usize key_length);
void hmac_sha384_init(HmacSha512Context& context, const u8* key, usize key_length);
void hmac_sha512_update(HmacSha512Context& context, const u8* data, usize length);
void hmac_sha384_update(HmacSha512Context& context, const u8* data, usize length);
void hmac_sha512_final(HmacSha512Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES]);
void hmac_sha384_final(HmacSha512Context& context, u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES]);
void hmac_sha512(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA512_BYTES]);
void hmac_sha384(const u8* key, usize key_length, const u8* data, usize length,
                 u8 out[MINIOS_LIB_CRYPTO_HMAC_SHA384_BYTES]);

void aes_encrypt_block(const u8* key, usize key_length, const u8 input[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                       u8 output[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]);
void aes_decrypt_block(const u8* key, usize key_length, const u8 input[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                       u8 output[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]);
// RFC 3686 in-place transform, AES key followed by a 4-byte salt. Callers
// must assign unique IVs under each key/salt and authenticate the packet.
// Borrow distinct key, IV and data buffers; invalid lengths and counter
// overflow leave data unchanged. Reentrant, O(length), no heap allocation.
[[nodiscard]] bool aes_ctr_rfc3686(const u8* material, usize material_bytes,
                                   const u8 iv[MINIOS_LIB_CRYPTO_CTR_IV_BYTES], u8* data, usize length);
// RFC 4106. Borrow non-overlapping buffers for one packet. Material is an
// AES key followed by a four-byte salt. Use a unique eight-byte explicit IV
// per key/salt. AAD is SPI plus the 32- or 64-bit sequence, in wire order.
// Seal writes ciphertext in place and an 8/12/16-byte tag; open verifies
// before changing data. Failure preserves both buffers. Reentrant, linear
// time in data_bytes, bounded stack, no heap allocation.
struct EspGcmPacket {
    const u8* material;
    usize material_bytes;
    const u8* iv;
    const u8* aad;
    usize aad_bytes;
    u8* data;
    usize data_bytes;

    [[nodiscard]] static constexpr bool valid_tag_size(usize bytes) {
        const auto truncated =
            bytes == MINIOS_LIB_CRYPTO_GCM_TAG_SHORT_BYTES || bytes == MINIOS_LIB_CRYPTO_GCM_TAG_MEDIUM_BYTES;
        return truncated || bytes == MINIOS_LIB_CRYPTO_GCM_TAG_FULL_BYTES;
    }
    [[nodiscard]] bool seal(u8* tag, usize tag_bytes) const;
    [[nodiscard]] bool open(const u8* tag, usize tag_bytes) const;
};

// 原地 CBC 变换，key_length 支持 16/24/32 字节，输入长度必须为 16 字节倍数；调用者保留原始 IV。
[[nodiscard]] bool aes_cbc_encrypt(const u8* key, usize key_length, const u8 iv[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                                   u8* data, usize length);
[[nodiscard]] bool aes_cbc_decrypt(const u8* key, usize key_length, const u8 iv[MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES],
                                   u8* data, usize length);

void aes128_encrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]);
void aes128_decrypt_block(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                          const u8 input[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES],
                          u8 output[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES]);
[[nodiscard]] bool aes128_cbc_encrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                                      const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length);
[[nodiscard]] bool aes128_cbc_decrypt(const u8 key[MINIOS_LIB_CRYPTO_AES128_KEY_BYTES],
                                      const u8 iv[MINIOS_LIB_CRYPTO_AES128_BLOCK_BYTES], u8* data, usize length);

}  // namespace lib
