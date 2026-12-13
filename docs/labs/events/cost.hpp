namespace fs::book {
void trial(u32 n) {
    static Ends p[128];
    File* ep = epoll_create();
    stats = {};
    for (u32 i = 0; i < n; ++i) {
        p[i].init();
        add(ep, p[i].r, EPOLLIN | EPOLLET, i);
    }
    u32 probes = stats.add;
    for (int j = 0; j < 4; ++j) KASSERT(write(p[n-1].w, "+", 1) == 1, "write");
    EpollEvent ev;
    KASSERT(epoll_wait(ep, &ev, 1, 0) == 1 && ev.data == n-1, "result");
    KASSERT(epoll_wait(ep, &ev, 1, 0) == 0, "no repeat");
    u32 scan = 0;
    for (u32 i = 0; i < n; ++i) scan += (mask(p[i].r) & EPOLLIN) != 0;
    KASSERT(scan == 1, "one ready");
    mod(ep, p[n-1].r, EPOLLIN, 999);
    del(ep, p[n-1].r);
    kprintf("[book] [cost] n=%u add=%u cb=%u link=%u live=%u mod=%u del=%u\n",
            n, probes, stats.cb, stats.link, stats.live, stats.mod, stats.del);
    close(ep);
    for (u32 i = 0; i < n; ++i) p[i].finish();
}
void test() {
    kprintf("[book] [layout] item=%lu wait=%lu ep=%lu event=%lu items_off=%lu ready_off=%lu\n",
            sizeof(EpItem), sizeof(sched::WaitEntry), sizeof(EventPoll), sizeof(EpollEvent),
            __builtin_offsetof(EpItem, item_link), __builtin_offsetof(EpItem, ready_link));
    trial(1);
    trial(16);
    trial(128);
}
}
