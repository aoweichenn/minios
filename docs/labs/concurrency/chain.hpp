namespace sched {
static void middle(void *) {
    arch::IrqGuard irq;
    y.lock();
    x.lock();
    x.unlock();
    y.unlock();
}
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *l = setup();
    auto *m = kthread_create("middle", middle, nullptr, 1024);
    while (m->state != TaskState::Sleeping)
        yield();
    auto *h = waiter(y, 4096);
    kprintf("[con] weights=%lu/%lu/%lu owners=%d/%d boosts=%lu/%lu\n",
            l->weight, m->weight, h->weight, x.owner() == l, y.owner() == m,
            x.boost_count(), y.boost_count());
    x.unlock();
    join(m);
    join(h);
    kprintf("[con] chain end=%lu completed=%lu\n", l->weight, completed);
}
} // namespace sched
