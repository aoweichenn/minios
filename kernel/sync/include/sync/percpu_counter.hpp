#pragma once

#include "arch/csr.hpp"
#include "arch/percpu.hpp"
#include "lib/atomic.hpp"
#include "lib/types.hpp"

namespace sync {

// Per-CPU Approximate Counter (analogous to Linux `struct percpu_counter`).
// Absorbs high-frequency updates into cache-line aligned CPU-local slots with zero
// cross-core atomic contention, folding into the global counter only every BATCH updates.
class PerCpuCounter {
public:
    static constexpr i64 BATCH = 32;

    void init(i64 initial = 0) {
        global_.store(initial, lib::MemoryOrder::Relaxed);
        for (usize i = 0; i < MAX_CPUS; ++i) {
            locals_[i].delta.store(0, lib::MemoryOrder::Relaxed);
        }
    }

    void add(i64 delta) {
        arch::IrqGuard irq;
        u64 cpu = arch::current_cpu().cpu_index;
        i64 cur = locals_[cpu].delta.load(lib::MemoryOrder::Relaxed) + delta;
        if (cur >= BATCH || cur <= -BATCH) {
            locals_[cpu].delta.store(0, lib::MemoryOrder::Relaxed);
            global_.fetch_add(cur, lib::MemoryOrder::Relaxed);
        } else {
            locals_[cpu].delta.store(cur, lib::MemoryOrder::Relaxed);
        }
    }

    // Fast approximate sum (reads only the global counter)
    i64 read_approx() const {
        return global_.load(lib::MemoryOrder::Relaxed);
    }

    // Exact sum across all CPUs
    i64 sum() const {
        i64 total = global_.load(lib::MemoryOrder::Acquire);
        for (usize i = 0; i < MAX_CPUS; ++i) {
            total += locals_[i].delta.load(lib::MemoryOrder::Acquire);
        }
        return total;
    }

private:
    struct alignas(CACHE_LINE_SIZE) LocalSlot {
        lib::Atomic<i64> delta{0};
    };

    lib::Atomic<i64> global_{0};
    LocalSlot locals_[MAX_CPUS];
};

}  // namespace sync
