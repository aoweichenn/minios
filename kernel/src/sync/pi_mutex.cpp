#include <lib/panic.hpp>
#include <sched/sched.hpp>
#include <sync/pi_mutex.hpp>

namespace sync {

namespace {
// Lock order is independent of acquisition order for nested PI mutexes.
IrqSpinLock g_pi_lock;
}  // namespace

void PiMutex::init() {
    this->owner_ = nullptr;
    this->next_ = nullptr;
    this->donation_ = 0;
    this->pi_boosts_.store(0);
    this->waiters_.init();
}

sched::Task* PiMutex::owner() const {
    IrqLockGuard guard(g_pi_lock);
    return this->owner_;
}

bool PiMutex::acquire_or_donate(sched::Task* self) {
    IrqLockGuard guard(g_pi_lock);
    if (!this->owner_) {
        this->owner_ = self;
        this->next_ = self->held_pi;
        self->held_pi = this;
        return true;
    }
    const auto weight = self->weight.load();
    if (weight > this->donation_) {
        this->donation_ = weight;
    }
    if (weight > this->owner_->weight.load()) {
        this->owner_->weight.store(weight);
        this->pi_boosts_.fetch_add(1);
    }
    return false;
}

void PiMutex::lock() {
    auto* const self = sched::current();
    for (;;) {
        const auto acquired = this->acquire_or_donate(self);
        if (acquired) {
            return;
        }
        sched::WaitEntry entry{};
        sched::prepare_to_wait(this->waiters_, &entry);
        const auto acquired_after_registration = this->acquire_or_donate(self);
        if (!acquired_after_registration) {
            sched::schedule_sleep();
        }
        sched::finish_wait(this->waiters_, &entry);
        if (acquired_after_registration) {
            return;
        }
    }
}

void PiMutex::unlock() {
    auto* const self = sched::current();
    {
        IrqLockGuard guard(g_pi_lock);
        KASSERT(this->owner_ == self, "PiMutex::unlock called by non-owner!");
        auto** link = &self->held_pi;
        while (*link != this) {
            link = &(*link)->next_;
        }
        *link = this->next_;
        this->next_ = nullptr;
        this->owner_ = nullptr;
        this->donation_ = 0;
        auto weight = self->base_weight;
        for (auto* held = self->held_pi; held; held = held->next_) {
            if (held->donation_ > weight) {
                weight = held->donation_;
            }
        }
        self->weight.store(weight);
    }
    this->waiters_.wake_all();
}

}  // namespace sync
