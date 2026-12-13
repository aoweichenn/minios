extern "C" u64 book_recheck();
namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *l = setup();
    auto *h = kthread_create("late", block, &x, 4096);
    while (!book_recheck())
        yield();
    kprintf("[con] gap weight=%lu high_queued=%d completed=%lu\n", l->weight,
            h->on_rq, completed);
    x.unlock();
    join(h);
    kprintf("[con] recheck=%lu completed=%lu\n", book_recheck(), completed);
}
} // namespace sched
