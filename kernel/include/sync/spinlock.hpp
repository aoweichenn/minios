#pragma once

#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// 按取票顺序获得锁，持锁区禁止阻塞。
class TicketSpinLock {
public:
    constexpr TicketSpinLock() = default;
    TicketSpinLock(const TicketSpinLock&) = delete;
    TicketSpinLock& operator=(const TicketSpinLock&) = delete;

    void lock() {
        u32 my_ticket = this->next_ticket_.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        while (this->serving_ticket_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != my_ticket) {
            arch::cpu_relax();
        }
    }

    bool try_lock() {
        u32 serving = this->serving_ticket_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        u32 expected = serving;
        if (this->next_ticket_.compare_exchange_strong(expected, serving + 1,
                                                       lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER,
                                                       lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
            return true;
        }
        return false;
    }

    void unlock() {
        u32 next = this->serving_ticket_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + 1;
        this->serving_ticket_.store(next, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }

private:
    lib::Atomic<u32> next_ticket_{0};
    lib::Atomic<u32> serving_ticket_{0};
};

// 记录中断状态，防止同一核的中断处理程序递归取锁。
class IrqSpinLock {
public:
    constexpr IrqSpinLock() = default;
    IrqSpinLock(const IrqSpinLock&) = delete;
    IrqSpinLock& operator=(const IrqSpinLock&) = delete;

    bool lock_irqsave() {
        bool was_enabled = arch::irq_enabled();
        arch::disable_irq();
        this->lock_.lock();
        return was_enabled;
    }

    void unlock_irqrestore(bool was_enabled) {
        this->lock_.unlock();
        if (was_enabled) {
            arch::enable_irq();
        }
    }

private:
    TicketSpinLock lock_;
};

class [[nodiscard("bind the guard to a local variable")]] SpinLockGuard {
public:
    explicit SpinLockGuard(TicketSpinLock& lock) : lock_(lock) { this->lock_.lock(); }
    ~SpinLockGuard() { this->lock_.unlock(); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

private:
    TicketSpinLock& lock_;
};

class [[nodiscard("bind the guard to a local variable")]] IrqLockGuard {
public:
    explicit IrqLockGuard(IrqSpinLock& lock) : lock_(lock), was_enabled_(this->lock_.lock_irqsave()) {}
    ~IrqLockGuard() { this->lock_.unlock_irqrestore(this->was_enabled_); }
    IrqLockGuard(const IrqLockGuard&) = delete;
    IrqLockGuard& operator=(const IrqLockGuard&) = delete;

private:
    IrqSpinLock& lock_;
    bool was_enabled_;
};

}  // namespace sync
