#pragma once

#include <lib/types.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace sync {

// Priority-Inheritance Mutex (analogous to Linux kernel/locking/rtmutex.c).
// Eliminates Priority Inversion: when a higher-weight task blocks waiting on
// this mutex, the current holder temporarily inherits the waiter's higher
// scheduling weight until unlock()!
class PiMutex {
public:
    void init();
    void lock();
    void unlock();

    u64 boost_count() const { return this->pi_boosts_; }
    sched::Task* owner() const { return this->owner_; }

private:
    IrqSpinLock lock_{};
    sched::Task* owner_ = nullptr;
    sched::WaitQueueHead waiters_{};
    u64 pi_boosts_ = 0;
};

}  // namespace sync
