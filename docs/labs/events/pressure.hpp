namespace fs::book {
static u8 block[4096], out[4096];
isize result;
void writer(void* arg) {
    result = write(static_cast<File*>(arg), "XY", 2);
    sched::exit_current(0);
}
void test() {
#ifdef WHOLE_WRITE
    constexpr usize prefix = 4095;
#else
    constexpr usize prefix = 4096;
#endif
    for (int broken = 0; broken < 2; ++broken) {
        Ends p;
        p.init();
        memset(block, '.', 4095);
        KASSERT(write(p.w, block, 4095) == 4095, "prefill");
        auto* wq = queue(p.r);
        auto* t = sched::kthread_create("pair", writer, p.w);
        while (wq->waiters.empty()) sched::yield();
        KASSERT(mask(p.w) == (prefix == 4096 ? 0U : 4U) && size(wq->waiters) == 1, "waiting");
        if (broken) {
            close(p.r);
            KASSERT(sched::wait_pid(t->pid) == 0, "join");
            kprintf("[book] [pressure] closed first=%ld mask=%u next=%ld\n",
                    result, mask(p.w), write(p.w, "Z", 1));
        } else {
            KASSERT(read(p.r, out, 4096) == prefix && !memcmp(out, block, 4095), "prefix");
            KASSERT(t->state == sched::TaskState::Runnable && wq->waiters.empty(), "awake");
            KASSERT(write(p.w, "Z", 1) == 1, "other writer");
            KASSERT(sched::wait_pid(t->pid) == 0, "join");
            char tail[4]{};
            if (prefix == 4096) tail[0] = out[4095];
            KASSERT(read(p.r, tail+(prefix-4095), 4098-prefix) == 4098-prefix, "suffix");
            kprintf("[book] [pressure] first=%ld stream=%s\n", result, tail);
            close(p.r);
        }
        close(p.w);
    }
}
}
