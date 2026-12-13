namespace fs::book {
File* ep;
i64 timeout;
void waiter(void*) {
    EpollEvent ev{};
    KASSERT(epoll_wait(ep, &ev, 1, timeout) == 1 && ev.data == 19, "one notification");
    sched::exit_current(0);
}
void test() {
    for (int mode = 0; mode < 4; ++mode) {
        Ends p;
        p.init();
        ep = epoll_create();
        timeout = mode == 3 ? 20 : -1;
        if (mode != 1) add(ep, p.r, mode == 2 ? EPOLLOUT : EPOLLIN, 19);
        if (mode == 1 || mode == 2) KASSERT(write(p.w, "A", 1) == 1, "before");
        auto* t = sched::kthread_create("wait", waiter, nullptr);
        while (t->state != sched::TaskState::Sleeping) sched::yield();
        auto* e = instance(ep);
        u32 before = size(e->wq.waiters);
        if (mode == 1) add(ep, p.r, EPOLLIN, 19);
        else if (mode == 2) mod(ep, p.r, EPOLLIN, 19);
        else KASSERT(write(p.w, "A", 1) == 1, "after");
        kprintf("[book] [block] mode=%d before=%u after=%u timer=%u ready=%u runnable=%u\n",
                mode, before, size(e->wq.waiters), !t->sleep_link.empty() ? 1U : 0U,
                ready(ep), t->state == sched::TaskState::Runnable ? 1U : 0U);
        if (mode == 3) {
            arch::write_sie(arch::read_sie() | arch::SIE_STIE);
        } else if (!e->wq.waiters.empty()) {
            // Controlled rescue after recording the state. Do not strand the worker.
            e->wq.wake_all(POLLIN);
        }
        KASSERT(sched::wait_pid(t->pid) == 0, "join");
        close(ep);
        p.finish();
    }
}
}
