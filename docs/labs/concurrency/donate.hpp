namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *l = setup();
    auto *h = waiter(x, 4096);
    auto ready_v = l->vruntime;
    auto delta = l->vdeadline - l->vruntime;
    u64 v = l->vruntime;
    on_timer_tick();
    u64 raised = l->vruntime - v;
    x.unlock();
    v = l->vruntime;
    on_timer_tick();
    kprintf("[con] queued_deadline_delta=%lu boosted_tick=%lu normal_tick=%lu "
            "base=%lu\n",
            delta, raised, l->vruntime - v, l->base_weight);
    KASSERT(l->vruntime >= ready_v && h->on_rq, "book: accounting");
    join(h);
}
} // namespace sched
