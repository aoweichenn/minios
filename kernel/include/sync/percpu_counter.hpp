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
    static constexpr i64 MINIOS_SYNC_PERCPU_BATCH_THRESHOLD = 32;

    void init(i64 initial = 0) {
        this->global_.store(initial, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        for (usize i = 0; i < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++i) {
            this->locals_[i].delta.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
    }

    void add(i64 delta) {
        arch::IrqGuard irq;
        u64 cpu = arch::current_cpu().cpu_index;
        i64 cur = this->locals_[cpu].delta.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + delta;
        if (cur >= MINIOS_SYNC_PERCPU_BATCH_THRESHOLD || cur <= -MINIOS_SYNC_PERCPU_BATCH_THRESHOLD) {
            this->locals_[cpu].delta.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            this->global_.fetch_add(cur, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        } else {
            this->locals_[cpu].delta.store(cur, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
    }

    // Fast approximate sum (reads only the global counter)
    i64 read_approx() const { return this->global_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER); }

    // Exact sum across all CPUs
    i64 sum() const {
        i64 total = this->global_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        for (usize i = 0; i < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++i) {
            total += this->locals_[i].delta.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        }
        return total;
    }

private:
    struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) LocalSlot {
        lib::Atomic<i64> delta{0};
    };

    lib::Atomic<i64> global_{0};
    LocalSlot locals_[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
};

}  // namespace sync
