#pragma once

#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace sync {

// Linux-style Sequence Lock (include/linux/seqlock.h).
// Readers never acquire any lock and never write to shared cache lines; if a
// concurrent writer modifies the protected data, readers detect the sequence
// change and retry. Used heavily in Linux timekeeping and VFS Dcache RCU-walk
// (`d_seq`).
class SeqLock {
public:
    constexpr SeqLock() = default;
    SeqLock(const SeqLock&) = delete;
    SeqLock& operator=(const SeqLock&) = delete;

    // Writer side: mutually excluded by IrqSpinLock
    bool write_begin() {
        bool irq = this->lock_.lock_irqsave();
        u64 s = this->seq_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        this->seq_.store(s + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);  // Odd = write in progress
        lib::atomic_thread_fence(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        return irq;
    }

    void write_end(bool irq) {
        lib::atomic_thread_fence(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        u64 s = this->seq_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        this->seq_.store(s + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);  // Even = consistent
        this->lock_.unlock_irqrestore(irq);
    }

    // Reader side: completely lock-free!
    u64 read_begin() const {
        for (;;) {
            u64 s = this->seq_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            if ((s & 1ULL) == 0) {
                return s;
            }
            arch::cpu_relax();
        }
    }

    bool read_retry(u64 start_seq) const {
        lib::atomic_thread_fence(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        return this->seq_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != start_seq;
    }

private:
    IrqSpinLock lock_;
    lib::Atomic<u64> seq_{0};
};

// RAII writer guard for SeqLock
class SeqWriteGuard {
public:
    explicit SeqWriteGuard(SeqLock& sl) : sl_(sl), irq_(this->sl_.write_begin()) {}
    ~SeqWriteGuard() { this->sl_.write_end(this->irq_); }
    SeqWriteGuard(const SeqWriteGuard&) = delete;
    SeqWriteGuard& operator=(const SeqWriteGuard&) = delete;

private:
    SeqLock& sl_;
    bool irq_;
};

}  // namespace sync
