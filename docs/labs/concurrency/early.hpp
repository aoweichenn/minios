namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    WaitQueueHead wq{};
    wq.init();
    WaitEntry e{};
    auto *l = current();
    u64 count = total_switches();
    prepare_to_wait(wq, &e);
    KASSERT(l->state == TaskState::Sleeping && !wq.waiters.empty(),
            "book: prepare");
    wq.wake_all();
    kprintf("[con] registered=1 wake_state=%u on_cpu=%d on_rq=%d detached=%d\n",
            static_cast<u32>(l->state), l->on_cpu.load(), l->on_rq,
            e.link.empty());
    schedule_sleep();
    finish_wait(wq, &e);
    kprintf("[con] running=%d switches=%lu\n",
            current()->state == TaskState::Running, total_switches() - count);
}
} // namespace sched
