namespace sched {
static u64 until;
static void worker(void *) {
    while (arch::timer::ticks() < until)
        arch::cpu_relax();
    exit_current(0);
}
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *a = kthread_create("A", worker, nullptr, 2048);
    auto *b = kthread_create("B", worker, nullptr, 512);
    auto *c = third ? kthread_create("C", worker, nullptr, 1024) : nullptr;
    KASSERT(a && b && (!third || c), "book: create");
    a->slice_ticks = a_slice;
    a->vdeadline = a->vruntime + calc_vdelta(a_slice, a->weight);
    recording = true;
    until = arch::timer::ticks() + 200;
    sleep_ticks(201);
    show_enqueues();
    kprintf("[con] slice=%lu ticks=%lu/%lu/%lu vr=%lu/%lu/%lu\n", a_slice,
            a->runtime_ticks, b->runtime_ticks, c ? c->runtime_ticks : 0,
            a->vruntime, b->vruntime, c ? c->vruntime : 0);
    KASSERT(wait_pid(a->pid) == 0 && wait_pid(b->pid) == 0, "book: join");
    if (c)
        KASSERT(wait_pid(c->pid) == 0, "book: join C");
}
} // namespace sched
