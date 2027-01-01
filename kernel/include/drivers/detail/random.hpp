#pragma once

#include <lib/hash.hpp>
#include <lib/hmac_drbg.hpp>
#include <lib/string.hpp>

namespace drivers::random::detail {
using Seed = u8[lib::HmacDrbg::MINIOS_LIB_DRBG_SEED_BYTES];

// Only the queue owner calls this after DMA completion. Keep a digest of
// the last accepted sample, never a copy of the seed. These checks detect
// stuck/repeating devices, not the entropy content of an arbitrary stream.
class SeedHistory {
public:
    [[nodiscard]] bool accept(const Seed& seed) {
        u8 difference = 0;
        for (const auto byte : seed) {
            difference |= static_cast<u8>(byte ^ seed[0]);
        }
        if (!difference) {
            return false;
        }
        lib::Sha256Context context{};
        u8 digest[lib::MINIOS_LIB_HASH_SHA256_BYTES]{};
        lib::sha256_init(context);
        lib::sha256_update(context, seed, sizeof(seed));
        lib::sha256_final(context, digest);
        lib::erase_bytes(&context, sizeof(context));
        const auto fresh = !this->present_ || memcmp(this->previous_, digest, sizeof(digest)) != 0;
        if (fresh) {
            memcpy(this->previous_, digest, sizeof(digest));
            this->present_ = true;
        }
        lib::erase_bytes(digest, sizeof(digest));
        return fresh;
    }

private:
    u8 previous_[lib::MINIOS_LIB_HASH_SHA256_BYTES]{};
    bool present_ = false;
};

enum class EntropyAction : u8 {
    MINIOS_DRIVERS_RNG_ACTION_IDLE,
    MINIOS_DRIVERS_RNG_ACTION_SUBMIT,
    MINIOS_DRIVERS_RNG_ACTION_RESEED,
    MINIOS_DRIVERS_RNG_ACTION_DISCARD,
    MINIOS_DRIVERS_RNG_ACTION_STOP,
};

// One descriptor at a time. The owner submits immediately on SUBMIT and
// observes the used ring before calling complete(). Even after a timeout
// the device owns the buffer until it returns that descriptor. A malformed
// ring permanently disables further submissions.
class Refresh {
public:
    constexpr Refresh(u64 interval_ticks, u64 timeout_ticks)
            : interval_ticks_(interval_ticks), timeout_ticks_(timeout_ticks) {}

    [[nodiscard]] usize offset() const { return this->offset_; }
    [[nodiscard]] bool pending() const { return this->pending_; }
    [[nodiscard]] EntropyAction poll(u64 now) {
        using enum EntropyAction;
        if (this->stopped_ || this->pending_) {
            return MINIOS_DRIVERS_RNG_ACTION_IDLE;
        }
        if (now - this->last_tick_ < this->interval_ticks_) {
            return MINIOS_DRIVERS_RNG_ACTION_IDLE;
        }
        this->last_tick_ = now;
        this->pending_ = true;
        this->offset_ = 0;
        return MINIOS_DRIVERS_RNG_ACTION_SUBMIT;
    }

    [[nodiscard]] EntropyAction complete(u64 now, u32 bytes) {
        using enum EntropyAction;
        const auto bad_size = !bytes || bytes > sizeof(Seed) - this->offset_;
        if (!this->pending_ || bad_size) {
            this->pending_ = false;
            this->stopped_ = true;
            return MINIOS_DRIVERS_RNG_ACTION_STOP;
        }
        const auto expired = now - this->last_tick_ >= this->timeout_ticks_;
        this->offset_ += bytes;
        if (!expired && this->offset_ < sizeof(Seed)) {
            return MINIOS_DRIVERS_RNG_ACTION_SUBMIT;
        }
        this->last_tick_ = now;
        this->pending_ = false;
        return expired ? MINIOS_DRIVERS_RNG_ACTION_DISCARD : MINIOS_DRIVERS_RNG_ACTION_RESEED;
    }

private:
    u64 interval_ticks_;
    u64 timeout_ticks_;
    u64 last_tick_ = 0;
    usize offset_ = 0;
    bool pending_ = false;
    bool stopped_ = false;
};
}  // namespace drivers::random::detail
