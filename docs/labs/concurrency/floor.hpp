namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    RunQueue q{};
    q.runnable.init();
    q.min_vruntime = 8000;
    static Task a, b;
    a.rq_link.init();
    b.rq_link.init();
    a.vruntime = 10;
    b.vruntime = 8100;
    a.weight = 0;
    b.weight = 4096;
    q.lock.lock();
    enqueue_locked(q, &a);
    enqueue_locked(q, &b);
    auto *first = pick_next_eevdf_locked(q);
    auto *second = pick_next_eevdf_locked(q);
    KASSERT(first == &a && second == &b && !pick_next_eevdf_locked(q),
            "book: pick");
    q.lock.unlock();
    kprintf("[con] clipped=%lu/%lu deadlines=%lu/%lu min_after=%lu\n",
            a.vruntime, b.vruntime, a.vdeadline, b.vdeadline, q.min_vruntime);
    kprintf("[con] fraction real=3 per_tick=%lu together=%lu\n",
            3 * calc_vdelta(1, 1536), calc_vdelta(3, 1536));
    kprintf("[con] high single=%lu slice=%lu\n", calc_vdelta(1, 1048577),
            calc_vdelta(2, 1048577));
}
} // namespace sched
