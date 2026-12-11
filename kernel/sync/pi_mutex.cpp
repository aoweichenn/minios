#include <sync/pi_mutex.hpp>

#include <lib/panic.hpp>
#include <sched/sched.hpp>

namespace sync {

void PiMutex::init() {
    owner_ = nullptr;
    pi_boosts_ = 0;
    waiters_.init();
}

void PiMutex::lock() {
    sched::Task *self = sched::current();
    for (;;) {
        {
            IrqLockGuard g(lock_);
            if (owner_ == nullptr) {
                owner_ = self;
                return;
            }
            // Priority Inheritance: boost holder's effective weight if a
            // higher-priority waiter blocks on it!
            if (self->weight > owner_->weight) {
                owner_->weight = self->weight;
                ++pi_boosts_;
            }
        }

        sched::WaitEntry entry{};
        sched::prepare_to_wait(waiters_, &entry);
        bool acquired = false;
        {
            IrqLockGuard g(lock_);
            if (owner_ == nullptr) {
                owner_ = self;
                acquired = true;
            } else if (self->weight > owner_->weight) {
                owner_->weight = self->weight;
                ++pi_boosts_;
            }
        }
        if (acquired) {
            sched::finish_wait(waiters_, &entry);
            return;
        }
        sched::schedule_sleep();
        sched::finish_wait(waiters_, &entry);
    }
}

void PiMutex::unlock() {
    sched::Task *self = sched::current();
    {
        IrqLockGuard g(lock_);
        KASSERT(owner_ == self, "PiMutex::unlock called by non-owner!");
        // Restore holder's original base weight after releasing the lock
        self->weight = self->base_weight;
        owner_ = nullptr;
    }
    waiters_.wake_all();
}

} // namespace sync
