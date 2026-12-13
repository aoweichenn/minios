namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *l = setup();
    auto *a = waiter(x, 512);
    auto *b = waiter(x, 4096);
    auto *c = waiter(x, 1024);
    auto boost = l->weight;
    x.unlock();
    kprintf("[con] peak=%lu boosts=%lu awake=%d/%d/%d owner=%d completed=%lu\n",
            boost, x.boost_count(), a->on_rq, b->on_rq, c->on_rq,
            x.owner() != nullptr, completed);
    x.lock();
    kprintf("[con] reacquired=%d weight=%lu waiting_to_run=%lu\n",
            x.owner() == l, l->weight,
            g_rqs[arch::current_cpu().cpu_index].nr_running);
    x.unlock();
    join(a);
    join(b);
    join(c);
    kprintf("[con] completed=%lu\n", completed);
}
} // namespace sched
