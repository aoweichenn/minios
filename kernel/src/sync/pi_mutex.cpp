#include <lib/panic.hpp>
#include <sched/sched.hpp>
#include <sync/pi_mutex.hpp>

namespace sync {

namespace {
// Lock order is independent of acquisition order for nested PI mutexes.
IrqSpinLock g_pi_lock;
}  // namespace

void PiMutex::init() {
    this->contenders_ = nullptr;
    this->owner_ = nullptr;
    this->next_ = nullptr;
    this->donation_ = 0;
    this->pi_boosts_.store(0);
    this->waiters_.init("mutex");
}

sched::Task* PiMutex::owner() const {
    IrqLockGuard guard(g_pi_lock);
    return this->owner_;
}

void PiMutex::donate_locked(u64 weight) {
    // A blocked task cannot release a held lock. Its weight can only grow
    // until it acquires the lock, so an unchanged owner ends propagation.
    for (auto* lock = this; lock && lock->owner_; lock = lock->owner_->waiting_pi) {
        if (weight > lock->donation_) {
            lock->donation_ = weight;
        }
        if (weight <= lock->owner_->weight.load()) {
            break;
        }
        lock->owner_->weight.store(weight);
        lock->pi_boosts_.fetch_add(1);
    }
}

void PiMutex::take_ownership_locked(sched::Task* self) {
    // Wakeups don't guarantee who wins. Retain all other contenders across
    // the unlocked interval, including waiters yet to join the sleep queue.
    u64 remaining = 0;
    auto** link = &this->contenders_;
    while (*link) {
        auto* const waiter = *link;
        if (waiter == self) {
            *link = self->pi_wait_next;
            self->pi_wait_next = nullptr;
            self->waiting_pi = nullptr;
            continue;
        }
        const auto weight = waiter->weight.load();
        if (weight > remaining) {
            remaining = weight;
        }
        link = &waiter->pi_wait_next;
    }
    this->owner_ = self;
    this->next_ = self->held_pi;
    self->held_pi = this;
    this->donate_locked(remaining);
}

bool PiMutex::acquire_or_donate(sched::Task* self) {
    IrqLockGuard guard(g_pi_lock);
    KASSERT(this->owner_ != self, "recursive PI lock");
    if (!this->owner_) {
        this->take_ownership_locked(self);
        return true;
    }
    if (!self->waiting_pi) {
        self->waiting_pi = this;
        self->pi_wait_next = this->contenders_;
        this->contenders_ = self;
    }
    this->donate_locked(self->weight.load());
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
