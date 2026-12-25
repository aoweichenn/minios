#pragma once

#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// Per-waiter MCS queue node (cache-line aligned so each spinning CPU polls ONLY
// its own private L1 cache line — eliminating cross-core cache-line bouncing!
// Analogous to Linux kernel/locking/mcs_spinlock.h / qspinlock.c)
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) McsNode {
    lib::Atomic<McsNode*> next{nullptr};
    lib::Atomic<bool> locked{false};
};

class McsSpinLock {
public:
    constexpr McsSpinLock() = default;
    McsSpinLock(const McsSpinLock&) = delete;
    McsSpinLock& operator=(const McsSpinLock&) = delete;

    void lock(McsNode& node) {
        node.next.store(nullptr, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        node.locked.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

        McsNode* prev = this->tail_.exchange(&node, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        if (prev != nullptr) {
            // Link ourselves after predecessor and spin strictly on local
            // `node.locked`
            prev->next.store(&node, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            while (node.locked.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                arch::cpu_relax();
            }
        }
    }

    void unlock(McsNode& node) {
        McsNode* succ = node.next.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (succ == nullptr) {
            McsNode* expected = &node;
            if (this->tail_.compare_exchange_strong(expected, nullptr,
                                                    lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER,
                                                    lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
                return;  // No successor was queued
            }
            // A successor exchanged `tail_` and is about to link `node.next`
            while ((succ = node.next.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) == nullptr) {
                arch::cpu_relax();
            }
        }
        // Hand off lock directly to successor's local cache line
        succ->locked.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }

private:
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<McsNode*> tail_{nullptr};
};

// RAII guard for McsSpinLock (node lives on caller's stack -> zero contention!)
class McsLockGuard {
public:
    explicit McsLockGuard(McsSpinLock& lock) : lock_(lock) { this->lock_.lock(this->node_); }
    ~McsLockGuard() { this->lock_.unlock(this->node_); }
    McsLockGuard(const McsLockGuard&) = delete;
    McsLockGuard& operator=(const McsLockGuard&) = delete;

private:
    McsSpinLock& lock_;
    McsNode node_{};
};

}  // namespace sync
