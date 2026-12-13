namespace sched {
static Task rows[33];
static WaitEntry member[33];
extern "C" void book_probe() {
    arch::IrqGuard irq;
    WaitQueueHead wq{};
    wq.init();
    for (usize i = 0; i < 33; ++i) {
        auto &t = rows[i];
        t.state = TaskState::Sleeping;
        t.on_cpu.store(
            true); // avoid injecting synthetic tasks into the real rq
        member[i].task = &t;
        member[i].link.init();
        wq.waiters.push_back(&member[i].link);
    }
    wq.wake_all();
    u64 n = 0;
    for (auto &t : rows)
        n += t.state == TaskState::Runnable;
    wq.wake_all();
    kprintf("[con] ready=%lu detached=%d empty=%d last_asleep=%d\n", n,
            member[32].link.empty(), wq.waiters.empty(),
            rows[32].state == TaskState::Sleeping);
}
} // namespace sched
