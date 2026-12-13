namespace fs {
extern "C" void book_probe() {
    File *pr, *pw;
    KASSERT(create_pipe(pr, pw), "create");
    File* ep[33];
    for (usize i = 0; i < 33; ++i) {
        ep[i] = epoll_create();
        EpollEvent ev{EPOLLIN | EPOLLET, i + 100};
        KASSERT(epoll_ctl(ep[i], EPOLL_CTL_ADD, pr, &ev), "add");
    }
    for (usize pass = 0; pass < 2; ++pass) {
        KASSERT(write(pw, "q", 1) == 1, "pipe");
        unsigned ready = 0;
        for (usize i = 0; i < 33; ++i) {
            EpollEvent out{};
            auto n = epoll_wait(ep[i], &out, 1, 0);
            KASSERT(n == 0 || (n == 1 && out.data == i + 100 && (out.events & EPOLLIN)), "ready");
            ready += unsigned(n);
        }
        kprintf("[watch] pass=%lu registered=%lu ready=%u\n", pass, 33-pass, ready);
        char c;
        KASSERT(read(pr, &c, 1) == 1 && c == 'q', "consume");
        if (!pass) KASSERT(epoll_ctl(ep[0], EPOLL_CTL_DEL, pr, nullptr), "detach");
    }
    for (auto* e : ep) close(e);
    sched::WaitQueueHead* target = nullptr;
    pr->fops->poll(pr, &target);
    KASSERT(target && target->waiters.empty(), "detached");
    close(pr);
    close(pw);
}
}  // namespace fs
