namespace sched {
static Task candidates[3];
static void task_case(usize j, u64 v, u64 w, u64 n) {
    auto &t = candidates[j];
    t.rq_link.init();
    t.vruntime = v;
    t.weight = w;
    t.slice_ticks = n;
}
static char choose() {
    RunQueue rq{};
    rq.runnable.init();
    rq.lock.lock();
    for (auto &t : candidates)
        enqueue_locked(rq, &t);
    auto *best = pick_next_eevdf_locked(rq);
    KASSERT(best && rq.nr_running == 2, "book: candidate count");
    for (auto &t : candidates)
        if (&t != best)
            t.rq_link.unlink();
    rq.lock.unlock();
    return static_cast<char>('A' + (best - candidates));
}
extern "C" void book_probe() {
    arch::IrqGuard irq;
    task_case(0, 1000, 2048, 4);
    task_case(1, 2200, 2048, 1);
    task_case(2, 2200, 512, 2);
    auto winner = choose();
    kprintf("[con] pick=%c deadlines=%lu/%lu/%lu\n", winner,
            candidates[0].vdeadline, candidates[1].vdeadline,
            candidates[2].vdeadline);
    constexpr u64 times[] = {1000, 2200, 4000};
    char row[65]{};
    for (usize i = 0; i < 1728; ++i) {
        usize code = i;
        for (int j = 2; j >= 0; --j) {
            auto val = code % 12;
            task_case(j, times[val / 4], val & 2 ? 2048 : 512, val & 1 ? 4 : 1);
            code /= 12;
        }
        row[i % 64] = choose();
        if (i % 64 == 63)
            kprintf("[wins] %s\n", row);
    }
}
} // namespace sched
