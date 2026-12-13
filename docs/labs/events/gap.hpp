namespace fs::book {
void test() {
    Ends p;
    p.init();
    File* ep = epoll_create();
    inject = p.w;
    add(ep, p.r, EPOLLIN | EPOLLET, 17);
    KASSERT(!inject, "interposition");
    EpollEvent ev{};
    u32 r = ready(ep);
    isize first = epoll_wait(ep, &ev, 1, 0);
    mod(ep, p.r, EPOLLIN | EPOLLET, 18);
    isize second = epoll_wait(ep, &ev, 1, 0);
    kprintf("[book] [gap] mask=%u queued=%u first=%ld mod=%ld tag=%lu\n",
            mask(p.r), r, first, second, ev.data);
    char a;
    KASSERT(read(p.r, &a, 1) == 1 && a == 'A', "preserved");
    close(ep);
    p.finish();
}
}
