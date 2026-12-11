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
    TicketSpinLock(const TicketSpinLock &) = delete;
    TicketSpinLock &operator=(const TicketSpinLock &) = delete;

    void lock() {
        u32 my_ticket = next_ticket_.fetch_add(1, lib::MemoryOrder::Relaxed);
        while (serving_ticket_.load(lib::MemoryOrder::Acquire) != my_ticket) {
            arch::cpu_relax();
        }
    }

    bool try_lock() {
        u32 serving = serving_ticket_.load(lib::MemoryOrder::Relaxed);
        u32 expected = serving;
        if (next_ticket_.compare_exchange_strong(expected, serving + 1,
                                                 lib::MemoryOrder::Acquire,
                                                 lib::MemoryOrder::Relaxed)) {
            return true;
        }
        return false;
    }

    void unlock() {
        u32 next = serving_ticket_.load(lib::MemoryOrder::Relaxed) + 1;
        serving_ticket_.store(next, lib::MemoryOrder::Release);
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
    IrqSpinLock(const IrqSpinLock &) = delete;
    IrqSpinLock &operator=(const IrqSpinLock &) = delete;

    bool lock_irqsave() {
        bool was_enabled = arch::irq_enabled();
        arch::disable_irq();
        lock_.lock();
        return was_enabled;
    }

    bool try_lock_irqsave(bool &was_enabled) {
        was_enabled = arch::irq_enabled();
        arch::disable_irq();
        if (lock_.try_lock()) {
            return true;
        }
        if (was_enabled) {
            arch::enable_irq();
        }
        return false;
    }

    void unlock_irqrestore(bool was_enabled) {
        lock_.unlock();
        if (was_enabled) {
            arch::enable_irq();
        }
    }

  private:
    TicketSpinLock lock_;
};

// RAII lock guard for TicketSpinLock
class SpinLockGuard {
  public:
    explicit SpinLockGuard(TicketSpinLock &lock) : lock_(lock) { lock_.lock(); }
    ~SpinLockGuard() { lock_.unlock(); }
    SpinLockGuard(const SpinLockGuard &) = delete;
    SpinLockGuard &operator=(const SpinLockGuard &) = delete;

  private:
    TicketSpinLock &lock_;
};

// RAII lock guard for IrqSpinLock
class IrqLockGuard {
  public:
    explicit IrqLockGuard(IrqSpinLock &lock)
        : lock_(lock), was_enabled_(lock_.lock_irqsave()) {}
    ~IrqLockGuard() { lock_.unlock_irqrestore(was_enabled_); }
    IrqLockGuard(const IrqLockGuard &) = delete;
    IrqLockGuard &operator=(const IrqLockGuard &) = delete;

  private:
    IrqSpinLock &lock_;
    bool was_enabled_;
};

} // namespace sync
