namespace fs::book {
void trial(u32 stale, u32 limit) {
    static Ends p[34];
    static EpollEvent out[34];
    File* ep = epoll_create();
    char ch;
    for (u32 i = 0; i <= stale; ++i) {
        p[i].init();
        add(ep, p[i].r, EPOLLIN | EPOLLET, i+1);
        KASSERT(write(p[i].w, "+", 1) == 1, "ready");
        if (i < stale) KASSERT(read(p[i].r, &ch, 1) == 1, "take");
    }
    u32 before = ready(ep);
    isize n = epoll_wait(ep, out, limit, 0);
    u32 left = ready(ep);
    isize m = epoll_wait(ep, out, limit, 0);
    KASSERT(n+m == 1 && out[0].data == stale+1, "only the last one");
    kprintf("[book] [stale] start=%u max=%u first=%ld left=%u second=%ld id=%lu\n",
            before, limit, n, left, m, out[0].data);
    close(ep);
    for (u32 i = 0; i <= stale; ++i) p[i].finish();
}
void test() {
    trial(1, 1);
    trial(1, 2);
    trial(32, 33);
    trial(33, 32);
}
}
