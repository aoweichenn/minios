namespace fs::book {
void test() {
    Ends p;
    p.init();
    File* ep[33];
    for (u32 i = 0; i < 33; ++i) {
        ep[i] = epoll_create();
        add(ep[i], p.r, EPOLLIN | EPOLLET, i);
    }
    auto sample = [&](u32 start) {
        KASSERT(write(p.w, "+", 1) == 1, "notify");
        EpollEvent out;
        u32 sum = 0, last = 0;
        for (u32 i = start; i < 33; ++i) {
            if (epoll_wait(ep[i], &out, 1, 0) == 1) {
                KASSERT(out.data == i, "identity");
                ++sum;
                last = i;
            }
        }
        kprintf("[book] [fan] callbacks=%u reported=%u last=%u\n",
                size(queue(p.r)->waiters), sum, last);
    };
    sample(0);
    sample(0);
    close(ep[0]);
    sample(1);
    for (u32 i = 1; i < 33; ++i) close(ep[i]);
    KASSERT(queue(p.r)->waiters.empty(), "detached");
    p.finish();
}
}
