#pragma once

#include <lib/types.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace sync {

// Non-recursive, non-cancellable. Donations follow the owner's wait chain.
// Callers must release all locks before exit and avoid cycles in lock order.
class PiMutex {
public:
    void init();
    void lock();
    void unlock();

    u64 boost_count() const { return this->pi_boosts_.load(); }
    sched::Task* owner() const;

private:
    bool acquire_or_donate(sched::Task* self);
    void donate_locked(u64 weight);
    void take_ownership_locked(sched::Task* self);
    sched::Task* contenders_ = nullptr;
    PiMutex* next_ = nullptr;
    u64 donation_ = 0;
    sched::Task* owner_ = nullptr;
    sched::WaitQueueHead waiters_{};
    lib::Atomic<u64> pi_boosts_{0};
};

}  // namespace sync
