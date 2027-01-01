#pragma once

#include <lib/types.hpp>

namespace proc {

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

private:
    IoLimits limits_{};
    u64 generation_ = 0;
    u64 read_bytes_until_us_ = 0;
    u64 write_bytes_until_us_ = 0;
    u64 reads_until_us_ = 0;
    u64 writes_until_us_ = 0;
};
}  // namespace proc
