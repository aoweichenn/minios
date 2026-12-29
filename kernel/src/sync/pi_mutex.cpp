#include <lib/panic.hpp>
#include <sched/sched.hpp>
#include <sync/pi_mutex.hpp>

namespace sync {

void PiMutex::init() {
    this->owner_ = nullptr;
    this->pi_boosts_ = 0;
    this->waiters_.init();
}

void PiMutex::lock() {
    sched::Task* self = sched::current();
    for (;;) {
        {
            IrqLockGuard g(this->lock_);
            if (this->owner_ == nullptr) {
                this->owner_ = self;
                return;
            }
            // Priority Inheritance: boost holder's effective weight if a
            // higher-priority waiter blocks on it!
            if (self->weight > this->owner_->weight) {
                this->owner_->weight = self->weight;
                ++this->pi_boosts_;
            }
        }

        sched::WaitEntry entry{};
        sched::prepare_to_wait(this->waiters_, &entry);
        bool acquired = false;
        {
            IrqLockGuard g(this->lock_);
            if (this->owner_ == nullptr) {
                this->owner_ = self;
                acquired = true;
            } else if (self->weight > this->owner_->weight) {
                this->owner_->weight = self->weight;
                ++this->pi_boosts_;
            }
        }
        if (acquired) {
            sched::finish_wait(this->waiters_, &entry);
            return;
        }
        sched::schedule_sleep();
        sched::finish_wait(this->waiters_, &entry);
    }
}

void PiMutex::unlock() {
    sched::Task* self = sched::current();
    {
        IrqLockGuard g(this->lock_);
        KASSERT(owner_ == self, "PiMutex::unlock called by non-owner!");
        // Restore holder's original base weight after releasing the lock
        self->weight = self->base_weight;
        this->owner_ = nullptr;
    }
    this->waiters_.wake_all();
}

}  // namespace sync
