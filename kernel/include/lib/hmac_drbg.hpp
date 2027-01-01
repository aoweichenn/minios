#pragma once

#include <lib/crypto.hpp>

namespace lib {

// HMAC_DRBG (SHA-256), SP 800-90A Rev. 1 section 10.1.2. Single owner,
// externally serialized. The seed must contain 32 bytes of entropy and a
// fresh 16-byte nonce from a trusted source. No personalization/additional
// input. No allocations. A refused request leaves output and state unchanged.
class HmacDrbg {
public:
    static constexpr usize MINIOS_LIB_DRBG_SEED_BYTES = 48;
    static constexpr usize MINIOS_LIB_DRBG_OUTPUT_LIMIT = 256;

    constexpr HmacDrbg() = default;
    HmacDrbg(const HmacDrbg&) = delete;
    HmacDrbg& operator=(const HmacDrbg&) = delete;
    void instantiate(const u8 (&seed)[MINIOS_LIB_DRBG_SEED_BYTES]);
    // Mix fresh trusted entropy into the existing state and restart the
    // request interval. Refuses an uninitialized or cleared generator.
    [[nodiscard]] bool reseed(const u8 (&entropy)[MINIOS_LIB_DRBG_SEED_BYTES]);
    [[nodiscard]] bool generate(u8* out, usize bytes);
    void clear();

private:
    void update(const u8* seed, usize length);
    void advance();
    u8 key_[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    u8 value_[MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    u64 requests_left_ = 0;
    bool initialized_ = false;
};

}  // namespace lib
