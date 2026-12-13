namespace fs::book {
void test() {
    Ends p;
    p.init();
    File* ep = epoll_create();
    auto* q = queue(p.r);
    add(ep, p.r, EPOLLIN, 71);
    auto sample = [&]() {
        EpollEvent ev{};
        u32 before = ready(ep);
        isize n = epoll_wait(ep, &ev, 1, 0);
        kprintf("[book] [mode] mask=%u before=%u n=%ld flags=%u id=%lu after=%u\n",
                mask(p.r), before, n, ev.events, ev.data, ready(ep));
    };
    char b[8]{};
    sample();
    KASSERT(write(p.w, "A", 1) == 1 && write(p.w, "B", 1) == 1, "AB");
    sample();
    KASSERT(read(p.r, b, 1) == 1 && b[0] == 'A', "A");
    sample();
    mod(ep, p.r, EPOLLIN | EPOLLET, 72);
    sample();
    sample();
    KASSERT(write(p.w, "C", 1) == 1, "still readable");
    sample();
    KASSERT(read(p.r, b, 2) == 2 && !memcmp(b, "BC", 2), "BC");
    q->wake_all(POLLOUT);
    sample();
    q->wake_all(0);
    sample();
    close(p.w);
    sample();
    sample();
    del(ep, p.r);
    KASSERT(q->waiters.empty(), "detached");
    close(ep);
    close(p.r);
}
}
