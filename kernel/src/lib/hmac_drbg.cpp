#include <lib/hmac_drbg.hpp>
#include <lib/string.hpp>

namespace lib {
namespace {
constexpr u64 MINIOS_LIB_DRBG_REQUEST_LIMIT = 1ULL << 48;
}

void HmacDrbg::clear() {
    erase_bytes(this->key_, sizeof(this->key_));
    erase_bytes(this->value_, sizeof(this->value_));
    this->requests_left_ = 0;
    this->initialized_ = false;
}

void HmacDrbg::instantiate(const u8 (&seed)[MINIOS_LIB_DRBG_SEED_BYTES]) {
    this->clear();
    memset(this->value_, 1, sizeof(this->value_));
    this->update(seed, sizeof(seed));
    this->requests_left_ = MINIOS_LIB_DRBG_REQUEST_LIMIT;
    this->initialized_ = true;
}

bool HmacDrbg::reseed(const u8 (&entropy)[MINIOS_LIB_DRBG_SEED_BYTES]) {
    if (!this->initialized_) {
        return false;
    }
    this->update(entropy, sizeof(entropy));
    this->requests_left_ = MINIOS_LIB_DRBG_REQUEST_LIMIT;
    return true;
}

void HmacDrbg::advance() {
    HmacSha256Context context{};
    hmac_sha256_init(context, this->key_, sizeof(this->key_));
    hmac_sha256_update(context, this->value_, sizeof(this->value_));
    hmac_sha256_final(context, this->value_);
    erase_bytes(&context, sizeof(context));
}

void HmacDrbg::update(const u8* seed, usize length) {
    const auto round = [&](u8 separator) {
        HmacSha256Context context{};
        hmac_sha256_init(context, this->key_, sizeof(this->key_));
        hmac_sha256_update(context, this->value_, sizeof(this->value_));
        hmac_sha256_update(context, &separator, sizeof(separator));
        hmac_sha256_update(context, seed, length);
        hmac_sha256_final(context, this->key_);
        erase_bytes(&context, sizeof(context));
        this->advance();
    };
    round(0);
    if (length) {
        round(1);
    }
}

bool HmacDrbg::generate(u8* out, usize bytes) {
    if (!this->requests_left_ || bytes > MINIOS_LIB_DRBG_OUTPUT_LIMIT) {
        return false;
    }
    if (!bytes) {
        return true;
    }
    if (!out) {
        return false;
    }
    while (bytes) {
        this->advance();
        const auto count = bytes < sizeof(this->value_) ? bytes : sizeof(this->value_);
        memcpy(out, this->value_, count);
        out += count;
        bytes -= count;
    }
    this->update(nullptr, 0);
    --this->requests_left_;
    return true;
}
}  // namespace lib
