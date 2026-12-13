namespace sched {
static sync::PiMutex x, y;
[[maybe_unused]] static u64 completed = 0;
static void block(void *arg) {
    arch::IrqGuard irq;
    auto *mutex = static_cast<sync::PiMutex *>(arg);
    mutex->lock();
    ++completed;
    mutex->unlock();
}
static Task *setup() {
    x.init();
    y.init();
    auto *l = current();
    l->base_weight = l->weight = 256;
    x.lock();
    return l;
}
[[maybe_unused]] static Task *waiter(sync::PiMutex &m, u64 w) {
    auto *t = kthread_create("waiter", block, &m, w);
    KASSERT(t, "book: waiter");
    while (t->state != TaskState::Sleeping)
        yield();
    return t;
}
static void join(Task *t) { KASSERT(wait_pid(t->pid) == 0, "book: child"); }
} // namespace sched
