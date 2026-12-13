namespace fs::book {
static Ends p[65];
static EpollEvent out[65];
void test() {
    File* ep = epoll_create();
    for (u32 i = 0; i < 65; ++i) {
        p[i].init();
        add(ep, p[i].r, EPOLLIN | EPOLLET, i);
        KASSERT(write(p[i].w, "+", 1) == 1, "prime");
    }
    u32 total = 0;
    while (total < 65) {
        isize n = epoll_wait(ep, out, 65, 0);
        KASSERT(n > 0 && n <= 65, "batch");
        for (isize j = 0; j < n; ++j) KASSERT(out[j].data == total++, "ordering");
        kprintf("[book] [batch] n=%ld first=%lu last=%lu left=%u\n",
                n, out[0].data, out[n-1].data, ready(ep));
    }
    KASSERT(epoll_wait(ep, out, 65, 0) == 0, "ET");
    for (u32 i = 0; i < 3; ++i) mod(ep, p[i].r, EPOLLIN, i);
    for (u32 i = 0; i < 3; ++i) {
        KASSERT(epoll_wait(ep, out, 2, 0) == 2, "LT");
        kprintf("[book] [lt] pair=%lu%lu left=%u\n", out[0].data, out[1].data, ready(ep));
    }
    close(ep);
    for (auto& x : p) x.finish();
}
}
