namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    RunQueue q{};
    q.runnable.init();
    static Task a, b, c;
    a.vruntime = 0;
    b.vruntime = 1024;
    c.vruntime = 1ULL << 52;
    a.slice_ticks = 8;
    b.slice_ticks = c.slice_ticks = 1;
    q.lock.lock();
    Task *all[] = {&a, &b, &c};
    for (auto t : all) {
        t->weight = 4096;
        t->rq_link.init();
        enqueue_locked(q, t);
    }
    auto *first = pick_next_eevdf_locked(q);
    for (auto t : all)
        if (t != first)
            t->rq_link.unlink();
    q.lock.unlock();
    kprintf("[con] picked_a=%d da=%lu db=%lu dc=%lu\n", first == &a,
            a.vdeadline, b.vdeadline, c.vdeadline);
}
} // namespace sched
