#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace proc {

constexpr u32 MINIOS_PROC_IO_DEFAULT_WEIGHT = 100;
constexpr u32 MINIOS_PROC_IO_MAX_WEIGHT = 10000;

// Serialized by the owning cgroup lock except for the two atomic values
// read by the dispatch queue. Times use the same monotonic microsecond clock.
// No allocation. A zero target disables feedback and clears the history.
class IoLatency {
public:
    void configure(u64 target_us) {
        if (this->target_us_.load() == target_us) {
            return;
        }
        this->boost_until_us_.store(0);
        this->average_us_ = 0;
        this->last_us_ = 0;
        this->target_us_.store(target_us);
    }

    [[nodiscard]] u64 target_us() const { return this->target_us_.load(); }
    [[nodiscard]] u64 average_us() const { return this->average_us_; }

    [[nodiscard]] u64 window_us() const {
        constexpr u64 MINIOS_PROC_IO_LATENCY_MIN_WINDOW_US = 100'000;
        constexpr u64 MINIOS_PROC_IO_LATENCY_MAX_WINDOW_US = 1'000'000;
        constexpr u64 MINIOS_PROC_IO_LATENCY_WINDOW_SCALE = 16;
        const auto target = this->target_us();
        if (target >= MINIOS_PROC_IO_LATENCY_MAX_WINDOW_US / MINIOS_PROC_IO_LATENCY_WINDOW_SCALE) {
            return MINIOS_PROC_IO_LATENCY_MAX_WINDOW_US;
        }
        const auto window = target * MINIOS_PROC_IO_LATENCY_WINDOW_SCALE;
        return window < MINIOS_PROC_IO_LATENCY_MIN_WINDOW_US ? MINIOS_PROC_IO_LATENCY_MIN_WINDOW_US : window;
    }

    void sample(u64 now_us, u64 elapsed_us) {
        const auto target = this->target_us();
        if (!target) {
            return;
        }
        const auto window = this->window_us();
        const auto elapsed = elapsed_us ? elapsed_us : 1;
        if (!this->average_us_ || now_us - this->last_us_ >= window) {
            this->average_us_ = elapsed;
        } else {
            constexpr u64 MINIOS_PROC_IO_LATENCY_SMOOTHING_FACTOR = 8;
            const auto rising = elapsed > this->average_us_;
            const auto delta = rising ? elapsed - this->average_us_ : this->average_us_ - elapsed;
            const auto step = delta / MINIOS_PROC_IO_LATENCY_SMOOTHING_FACTOR +
                              (delta % MINIOS_PROC_IO_LATENCY_SMOOTHING_FACTOR != 0);
            this->average_us_ = rising ? this->average_us_ + step : this->average_us_ - step;
        }
        this->last_us_ = now_us;
        const auto until = now_us > UINT64_MAX - window ? UINT64_MAX : now_us + window;
        this->boost_until_us_.store(this->average_us_ > target ? until : 0);
    }

    // Queue readers never acquire group locks. The shorter target only
    // takes precedence after a miss or when this request has waited that long.
    [[nodiscard]] bool urgent(u64 now_us, u64 submitted_us, u64 target) const {
        if (!target) {
            return false;
        }
        return now_us - submitted_us >= target || now_us < this->boost_until_us_.load();
    }

private:
    lib::Atomic<u64> target_us_{0};
    lib::Atomic<u64> boost_until_us_{0};
    u64 average_us_ = 0;
    u64 last_us_ = 0;
};

// Sibling shares for 4 KiB data requests. Configuration is published
// atomically; the device arbiter exclusively owns the virtual clocks.
struct IoShare {
    lib::Atomic<u32> weight{MINIOS_PROC_IO_DEFAULT_WEIGHT};
    IoLatency latency{};
    u64 pass = 0;
    u64 child_clock = 0;
};

// One device, four independent limits. Zero means unlimited in kernel state.
struct IoUsage {
    u64 read_bytes = 0;
    u64 write_bytes = 0;
    u64 reads = 0;
    u64 writes = 0;

    void add(bool write, u64 bytes, u64 operations);
};

struct IoLimits {
    u64 rbps = 0;
    u64 wbps = 0;
    u64 riops = 0;
    u64 wiops = 0;

    [[nodiscard]] bool active() const { return this->rbps || this->wbps || this->riops || this->wiops; }
    bool operator==(const IoLimits&) const = default;
};

// All operations require the owning group's lock. O(1), no allocation.
// reserve() returns an absolute monotonic deadline in microseconds, or zero
// for an unrestricted batch. A changed configuration cancels old deadlines.
class IoLimiter {
public:
    [[nodiscard]] const IoLimits& limits() const { return this->limits_; }
    [[nodiscard]] u64 generation() const { return this->generation_; }
    void configure(const IoLimits& limits);
    [[nodiscard]] u64 reserve(const IoUsage& usage, u64 now_us);
    // A MiniFS writeback can require both metadata reads and data writes.
    // Earliest start after all four existing reservations, zero if unused.
    [[nodiscard]] u64 writeback_ready_us() const;

private:
    IoLimits limits_{};
    u64 generation_ = 0;
    u64 read_bytes_until_us_ = 0;
    u64 write_bytes_until_us_ = 0;
    u64 reads_until_us_ = 0;
    u64 writes_until_us_ = 0;
};
}  // namespace proc
