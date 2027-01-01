#pragma once

#include <lib/types.hpp>

namespace fs::detail {

// One per open description. The caller serializes updates and supplies a
// monotonic clock and cumulative stall time in microseconds. O(1), no heap.
class PressureWindow {
public:
    [[nodiscard]] bool arm(u64 now_us, u64 total_us, u64 threshold_us, u64 window_us, bool privileged) {
        constexpr u64 MINIOS_FS_PSI_WINDOW_MAX_US = 10000000;
        constexpr u64 MINIOS_FS_PSI_UNPRIVILEGED_STEP_US = 2000000;
        if (!threshold_us || threshold_us > window_us) {
            return false;
        }
        if (window_us > MINIOS_FS_PSI_WINDOW_MAX_US || this->window_us_) {
            return false;
        }
        if (!privileged && window_us % MINIOS_FS_PSI_UNPRIVILEGED_STEP_US) {
            return false;
        }
        this->threshold_us_ = threshold_us;
        this->window_us_ = window_us;
        this->start_us_ = now_us;
        this->total_us_ = total_us;
        return true;
    }

    // Interpolate the overlapping part of the previous window. Keep a
    // second crossing pending until the rate limit expires, even if idle.
    [[nodiscard]] bool sample(u64 now_us, u64 total_us, bool enabled) {
        if (!this->window_us_ || now_us < this->start_us_) {
            return false;
        }
        const auto delta = total_us >= this->total_us_ ? total_us - this->total_us_ : 0;
        this->total_us_ = total_us;
        if (!enabled) {
            this->start_us_ = now_us;
            this->previous_us_ = 0;
            this->current_us_ = 0;
            this->deferred_ = false;
            return false;
        }
        const auto elapsed = now_us - this->start_us_;
        if (elapsed >= this->window_us_) {
            this->previous_us_ = elapsed / this->window_us_ == 1 ? this->current_us_ : 0;
            this->current_us_ = 0;
            this->start_us_ = now_us - elapsed % this->window_us_;
        }
        if (delta) {
            const auto headroom = this->window_us_ - this->current_us_;
            this->current_us_ += delta < headroom ? delta : headroom;
            const auto overlap = this->window_us_ - (now_us - this->start_us_);
            const auto growth = this->current_us_ + this->previous_us_ * overlap / this->window_us_;
            if (growth >= this->threshold_us_) {
                this->deferred_ = true;
            }
        }
        if (!this->deferred_ || now_us < this->next_us_) {
            return false;
        }
        this->next_us_ = now_us + this->window_us_;
        this->deferred_ = false;
        return true;
    }

private:
    u64 threshold_us_ = 0;
    u64 window_us_ = 0;
    u64 start_us_ = 0;
    u64 total_us_ = 0;
    u64 current_us_ = 0;
    u64 previous_us_ = 0;
    u64 next_us_ = 0;
    bool deferred_ = false;
};
}  // namespace fs::detail
