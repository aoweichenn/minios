#pragma once

#include <lib/types.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace sync {

// Direct priority inheritance. Each owned lock contributes its highest
// waiting weight until release. Donations do not propagate through chains.
class PiMutex {
public:
    void init();
    void lock();
    void unlock();

    u64 boost_count() const { return this->pi_boosts_.load(); }
    sched::Task* owner() const;

private:
    bool acquire_or_donate(sched::Task* self);
    PiMutex* next_ = nullptr;
    u64 donation_ = 0;
    sched::Task* owner_ = nullptr;
    sched::WaitQueueHead waiters_{};
    lib::Atomic<u64> pi_boosts_{0};
};

}  // namespace sync
