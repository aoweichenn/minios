#pragma once

#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// Per-CPU Approximate Counter (analogous to Linux `struct percpu_counter`).
// Absorbs high-frequency updates into cache-line aligned CPU-local slots with
// zero cross-core atomic contention, folding into the global counter only every
// BATCH updates.
class PerCpuCounter {
public:
    static constexpr i64 kBatch = 32;

    void init(i64 initial = 0) {
        this->global_.store(initial, lib::MemoryOrder::Relaxed);
        for (usize i = 0; i < arch::kMaxCpus; ++i) {
            this->locals_[i].delta.store(0, lib::MemoryOrder::Relaxed);
        }
    }

    void add(i64 delta) {
        arch::IrqGuard irq;
        u64 cpu = arch::current_cpu().cpu_index;
        i64 cur = this->locals_[cpu].delta.load(lib::MemoryOrder::Relaxed) + delta;
        if (cur >= kBatch || cur <= -kBatch) {
            this->locals_[cpu].delta.store(0, lib::MemoryOrder::Relaxed);
            this->global_.fetch_add(cur, lib::MemoryOrder::Relaxed);
        } else {
            this->locals_[cpu].delta.store(cur, lib::MemoryOrder::Relaxed);
        }
    }

    // Fast approximate sum (reads only the global counter)
    i64 read_approx() const { return this->global_.load(lib::MemoryOrder::Relaxed); }

    // Exact sum across all CPUs
    i64 sum() const {
        i64 total = this->global_.load(lib::MemoryOrder::Acquire);
        for (usize i = 0; i < arch::kMaxCpus; ++i) {
            total += this->locals_[i].delta.load(lib::MemoryOrder::Acquire);
        }
        return total;
    }

private:
    struct alignas(arch::kCacheLineSize) LocalSlot {
        lib::Atomic<i64> delta{0};
    };

    lib::Atomic<i64> global_{0};
    LocalSlot locals_[arch::kMaxCpus];
};

}  // namespace sync
