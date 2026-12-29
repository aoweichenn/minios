#pragma once

#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// FIFO-fair Ticket SpinLock (analogous to classic Linux ticket_spinlock).
// Eliminates starvation across SMP cores under heavy contention.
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
        // 与 unlock 在同一个计数器上的 release 配对。
        const auto serving = this->serving_ticket_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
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

// IRQ-safe Ticket SpinLock (analogous to Linux spin_lock_irqsave /
// spin_unlock_irqrestore).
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

    bool try_lock_irqsave(bool& was_enabled) {
        was_enabled = arch::irq_enabled();
        arch::disable_irq();
        if (this->lock_.try_lock()) {
            return true;
        }
        if (was_enabled) {
            arch::enable_irq();
        }
        return false;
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

// RAII lock guard for TicketSpinLock
class [[nodiscard("bind the guard to a local variable")]] SpinLockGuard {
public:
    explicit SpinLockGuard(TicketSpinLock& lock) : lock_(lock) { this->lock_.lock(); }
    ~SpinLockGuard() { this->lock_.unlock(); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

private:
    TicketSpinLock& lock_;
};

// RAII lock guard for IrqSpinLock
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
