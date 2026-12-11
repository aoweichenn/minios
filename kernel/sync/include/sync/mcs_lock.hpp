#pragma once

#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// Per-waiter MCS queue node (cache-line aligned so each spinning CPU polls ONLY
// its own private L1 cache line — eliminating cross-core cache-line bouncing!
// Analogous to Linux kernel/locking/mcs_spinlock.h / qspinlock.c)
struct alignas(CACHE_LINE_SIZE) McsNode {
    lib::Atomic<McsNode *> next{nullptr};
    lib::Atomic<bool> locked{false};
};

class McsSpinLock {
  public:
    constexpr McsSpinLock() = default;
    McsSpinLock(const McsSpinLock &) = delete;
    McsSpinLock &operator=(const McsSpinLock &) = delete;

    void lock(McsNode &node) {
        node.next.store(nullptr, lib::MemoryOrder::Relaxed);
        node.locked.store(true, lib::MemoryOrder::Relaxed);

        McsNode *prev = tail_.exchange(&node, lib::MemoryOrder::AcqRel);
        if (prev != nullptr) {
            // Link ourselves after predecessor and spin strictly on local
            // `node.locked`
            prev->next.store(&node, lib::MemoryOrder::Release);
            while (node.locked.load(lib::MemoryOrder::Acquire)) {
                arch::cpu_relax();
            }
        }
    }

    void unlock(McsNode &node) {
        McsNode *succ = node.next.load(lib::MemoryOrder::Acquire);
        if (succ == nullptr) {
            McsNode *expected = &node;
            if (tail_.compare_exchange_strong(expected, nullptr,
                                              lib::MemoryOrder::Release,
                                              lib::MemoryOrder::Relaxed)) {
                return; // No successor was queued
            }
            // A successor exchanged `tail_` and is about to link `node.next`
            while ((succ = node.next.load(lib::MemoryOrder::Acquire)) ==
                   nullptr) {
                arch::cpu_relax();
            }
        }
        // Hand off lock directly to successor's local cache line
        succ->locked.store(false, lib::MemoryOrder::Release);
    }

  private:
    alignas(CACHE_LINE_SIZE) lib::Atomic<McsNode *> tail_{nullptr};
};

// RAII guard for McsSpinLock (node lives on caller's stack -> zero contention!)
class McsLockGuard {
  public:
    explicit McsLockGuard(McsSpinLock &lock) : lock_(lock) {
        lock_.lock(node_);
    }
    ~McsLockGuard() { lock_.unlock(node_); }
    McsLockGuard(const McsLockGuard &) = delete;
    McsLockGuard &operator=(const McsLockGuard &) = delete;

  private:
    McsSpinLock &lock_;
    McsNode node_{};
};

} // namespace sync
